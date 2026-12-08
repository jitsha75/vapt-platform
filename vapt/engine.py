"""Scan orchestration: create scans, hand jobs to workers, ingest results.

Phase 1 uses PostgreSQL as the job queue (``SELECT ... FOR UPDATE SKIP
LOCKED``), which keeps the self-hosted stack to one database. The interface
(create_scan / claim_job / run_job / finalize_scan) is what Temporal will sit
behind in Phase 2.
"""

from __future__ import annotations

import fcntl
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from vapt import intel, scope
from vapt.config import get_settings
from vapt.models import (
    SEVERITIES,
    Authorisation,
    Finding,
    FindingStatus,
    Job,
    Scan,
    ScanStatus,
    Target,
    audit,
    utcnow,
)
from vapt.normalize import SEV_ORDER, RawFinding
from vapt.safezip import Limits, safe_extract
from vapt.scanners import PROFILES, REGISTRY, queue_for
from vapt.scanners.base import JobContext, ToolError, ToolSkipped
from vapt.scoring import prioritise

log = logging.getLogger(__name__)


class ScanRefused(Exception):
    pass


# ------------------------------------------------------------ creation ----

def create_scan(session: Session, target: Target, profile: str, *, user_id: int | None,
                options: dict | None = None) -> Scan:
    if profile not in PROFILES:
        raise ScanRefused(f"unknown profile {profile}")
    spec = PROFILES[profile]
    if target.kind not in spec["kinds"]:
        raise ScanRefused(f"profile {profile} does not apply to a {target.kind} target")

    auth_id = None
    scope_note = "passive analysis, no traffic sent to the target"
    if spec["active"] and target.kind == "url":
        auths = session.scalars(select(Authorisation).where(Authorisation.project_id == target.project_id)).all()
        try:
            decision = scope.check_active_target(target.ref, auths,
                                                 allow_local=get_settings().allow_local_targets)
        except scope.ScopeError as exc:
            decision = scope.ScopeDecision(False, str(exc))
        if not decision.allowed:
            audit(session, user_id, "scan.refused", target_id=target.id, profile=profile, reason=decision.reason)
            raise ScanRefused(decision.reason)
        auth_id = decision.authorisation_id
        scope_note = decision.reason
    elif spec["active"] and target.kind == "container" and not get_settings().allow_local_targets:
        raise ScanRefused("local container scanning is disabled on this installation")
    elif spec["active"]:
        scope_note = "container on the local Docker host"

    scan = Scan(target_id=target.id, profile=profile, authorisation_id=auth_id, options=options or {},
                created_by=user_id, summary={"scope": scope_note})
    session.add(scan)
    session.flush()
    for tool in spec["tools"]:
        session.add(Job(scan_id=scan.id, queue=queue_for(tool), tool=tool))
    audit(session, user_id, "scan.created", scan_id=scan.id, target_id=target.id, profile=profile,
          scope=scope_note, authorisation_id=auth_id)
    return scan


# --------------------------------------------------------------- queue ----

def claim_job(session: Session, queue: str) -> Job | None:
    stmt = (select(Job).where(Job.queue == queue, Job.status == "queued").order_by(Job.id).limit(1))
    if session.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    job = session.scalars(stmt).first()
    if not job:
        return None
    scan = session.get(Scan, job.scan_id)
    if scan.status == ScanStatus.cancelled.value:
        job.status = "cancelled"
        return None
    job.status = "running"
    job.attempts += 1
    job.started_at = utcnow()
    if scan.status == ScanStatus.queued.value:
        scan.status = ScanStatus.running.value
        scan.started_at = utcnow()
    return job


def requeue_stale(session: Session, older_than_minutes: int = 120) -> int:
    """Jobs left 'running' by a crashed worker go back to the queue once."""
    cutoff = datetime.now(timezone.utc).timestamp() - older_than_minutes * 60
    n = 0
    for job in session.scalars(select(Job).where(Job.status == "running")):
        started = job.started_at
        if started and started.replace(tzinfo=started.tzinfo or timezone.utc).timestamp() < cutoff:
            job.status = "queued" if job.attempts < 2 else "failed"
            job.error = "worker stopped while running" if job.status == "failed" else ""
            n += 1
    return n


# ------------------------------------------------------------ execution ----

def _prepare_source(scan: Scan, target: Target) -> Path:
    s = get_settings()
    dest = s.work_dir / str(scan.id) / "src"
    marker = dest.parent / ".extracted"
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest.parent / ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not (marker.exists() and dest.is_dir()):
            if dest.exists():
                shutil.rmtree(dest)
            upload = s.uploads_dir / f"{target.ref}.zip"
            safe_extract(upload, dest, Limits(max_total_bytes=s.max_extracted_mb * 1024 * 1024,
                                              max_files=s.max_files, max_ratio=s.max_compression_ratio))
            marker.touch()
    return dest


def run_job(session: Session, job: Job) -> None:
    """Run one tool and ingest its findings. Commits are left to the caller."""
    scan = session.get(Scan, job.scan_id)
    target = session.get(Target, scan.target_id)
    s = get_settings()
    ctx = JobContext(settings=s, scan_id=scan.id, job_id=job.id, target_kind=target.kind, target_ref=target.ref,
                     options=scan.options or {}, workdir=s.work_dir / str(scan.id))
    ctx.workdir.mkdir(parents=True, exist_ok=True)
    try:
        if target.kind == "code":
            ctx.source_dir = _prepare_source(scan, target)
        _, adapter = REGISTRY[job.tool]
        result = adapter(ctx)
        for r in result.findings:
            r.tool = job.tool  # record the job's tool name so lifecycle checks line up
        n = ingest(session, scan, target, result.findings)
        job.status = "done"
        job.raw_path = result.raw_path
        job.tool_version = result.version
        job.finding_count = n
        job.error = result.note
    except ToolSkipped as exc:
        job.status = "skipped"
        job.error = str(exc)
    except (ToolError, ValueError) as exc:
        job.status = "failed"
        job.error = str(exc)[:4000]
    except Exception as exc:  # unexpected: keep the worker alive, record the error
        log.exception("job %s failed", job.id)
        job.status = "failed"
        job.error = f"{type(exc).__name__}: {exc}"[:4000]
    job.finished_at = utcnow()


def ingest(session: Session, scan: Scan, target: Target, raws: list[RawFinding]) -> int:
    """Upsert findings by fingerprint. Returns the number of distinct findings."""
    groups: dict[str, list[RawFinding]] = {}
    for r in raws:
        groups.setdefault(r.fingerprint(), []).append(r)
    now = utcnow()
    for fp, group in groups.items():
        group.sort(key=lambda r: SEV_ORDER[r.severity])  # most severe report first
        for attempt in range(2):
            existing = session.scalars(select(Finding).where(Finding.target_id == target.id,
                                                             Finding.fingerprint == fp)).first()
            if existing:
                for r in group:
                    _merge(existing, r, scan.id, now)
                break
            try:
                with session.begin_nested():
                    f = _new_finding(target.id, fp, group[0], scan.id, now)
                    for r in group[1:]:
                        _merge(f, r, scan.id, now)
                    session.add(f)
                break
            except IntegrityError:
                continue  # another worker inserted it first: merge instead
    return len(groups)


def _new_finding(target_id: int, fp: str, r: RawFinding, scan_id: int, now) -> Finding:
    return Finding(
        target_id=target_id, fingerprint=fp, category=r.category, tools=[r.tool], rule_id=r.rule_id[:255],
        title=r.title, description=r.description, remediation=r.remediation, severity=r.severity, cvss=r.cvss,
        cve=r.cve, cwe=r.cwe, owasp=r.owasp, location=r.location[:1000], evidence=r.evidence,
        package=r.package, installed_version=r.installed_version, fixed_version=r.fixed_version[:255],
        references=r.references[:8], confirmed=r.confirmed, first_seen_scan=scan_id, last_seen_scan=scan_id,
        first_seen=now, last_seen=now,
    )


def _merge(f: Finding, r: RawFinding, scan_id: int, now) -> None:
    if r.tool not in (f.tools or []):
        f.tools = [*(f.tools or []), r.tool]
    if SEV_ORDER[r.severity] < SEV_ORDER.get(f.severity, 4):
        f.severity = r.severity
    f.confirmed = f.confirmed or r.confirmed
    f.cvss = max(filter(None, [f.cvss, r.cvss]), default=None)
    f.fixed_version = f.fixed_version or r.fixed_version
    f.evidence = r.evidence or f.evidence
    f.last_seen = now
    f.last_seen_scan = scan_id
    if f.status == FindingStatus.fixed.value:
        f.status = FindingStatus.open.value
        f.regression = True


# ------------------------------------------------------------ finishing ----

def finalize_scan_if_done(session: Session, scan_id: int) -> bool:
    scan = session.get(Scan, scan_id)
    jobs = scan.jobs
    if any(j.status in ("queued", "running") for j in jobs):
        return False
    target = session.get(Target, scan.target_id)
    ok_tools = {j.tool for j in jobs if j.status in ("done", "skipped")}
    failed = [j for j in jobs if j.status == "failed"]

    # Lifecycle: an open finding that every reporting tool re-checked, and
    # did not see this time, is marked fixed. A failed tool never closes
    # findings it owns.
    for f in session.scalars(select(Finding).where(Finding.target_id == target.id,
                                                   Finding.status == FindingStatus.open.value)):
        if f.last_seen_scan != scan.id and set(f.tools or []) <= ok_tools:
            f.status = FindingStatus.fixed.value

    rescore_target(session, target)

    counts = dict(session.execute(
        select(Finding.priority, func.count()).where(Finding.target_id == target.id,
                                                     Finding.status == FindingStatus.open.value,
                                                     Finding.last_seen_scan == scan.id)
        .group_by(Finding.priority)).all())
    sev = dict(session.execute(
        select(Finding.severity, func.count()).where(Finding.target_id == target.id,
                                                     Finding.status == FindingStatus.open.value,
                                                     Finding.last_seen_scan == scan.id)
        .group_by(Finding.severity)).all())
    fixed = session.scalar(select(func.count()).select_from(Finding).where(
        Finding.target_id == target.id, Finding.status == FindingStatus.fixed.value,
        Finding.last_seen_scan != scan.id, Finding.last_seen_scan.is_not(None)))
    scan.summary = {**(scan.summary or {}),
                    "priority": {p: counts.get(p, 0) for p in ("P1", "P2", "P3", "P4")},
                    "severity": {s: sev.get(s, 0) for s in SEVERITIES},
                    "fixed_total": fixed or 0,
                    "failed_tools": [j.tool for j in failed]}
    if scan.status != ScanStatus.cancelled.value:
        if failed and len(failed) == len(jobs):
            scan.status = ScanStatus.failed.value
            scan.error = "; ".join(f"{j.tool}: {j.error[:200]}" for j in failed)
        elif failed:
            scan.status = ScanStatus.partial.value
        else:
            scan.status = ScanStatus.completed.value
    scan.finished_at = utcnow()
    return True


def rescore_target(session: Session, target: Target) -> None:
    findings = session.scalars(select(Finding).where(Finding.target_id == target.id)).all()
    intel_map = intel.enrich(session, {f.cve for f in findings if f.cve})
    for f in findings:
        entry = intel_map.get(f.cve.upper()) if f.cve else None
        if entry:
            f.kev = entry.kev
            f.epss = entry.epss
        f.priority, f.priority_reason = prioritise(
            severity=f.severity, category=f.category, kev=f.kev, epss=f.epss, confirmed=f.confirmed,
            internet_facing=target.internet_facing, criticality=target.criticality, cve=f.cve)


def cancel_scan(session: Session, scan: Scan, user_id: int | None) -> None:
    scan.status = ScanStatus.cancelled.value
    session.execute(update(Job).where(Job.scan_id == scan.id, Job.status == "queued").values(status="cancelled"))
    audit(session, user_id, "scan.cancelled", scan_id=scan.id)


def cleanup_scan_workdir(scan_id: int) -> None:
    """Uploaded code is deleted once the scan is over (data minimisation)."""
    shutil.rmtree(get_settings().work_dir / str(scan_id), ignore_errors=True)
