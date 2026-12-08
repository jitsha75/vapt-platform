from sqlalchemy import select

from vapt import engine
from vapt.db import session_scope
from vapt.models import Finding, Job, Project, Target
from vapt.normalize import RawFinding


def raw(rule="r", loc="a.py:1", sev="high", tool="semgrep", cwe="CWE-89"):
    return RawFinding(category="sast", tool=tool, rule_id=rule, title=rule, severity=sev, cwe=cwe, location=loc)


def setup_target(s, kind="code", ref="x"):
    p = Project(name="p")
    s.add(p)
    s.flush()
    t = Target(project_id=p.id, kind=kind, name="t", ref=ref)
    s.add(t)
    s.flush()
    return t


def finish(s, scan, tools_ok=("semgrep",)):
    for j in scan.jobs:
        j.status = "done" if j.tool in tools_ok else "failed"
    s.flush()
    assert engine.finalize_scan_if_done(s, scan.id)


def test_lifecycle_open_fixed_regression(settings):
    with session_scope() as s:
        t = setup_target(s)
        scan1 = engine.create_scan(s, t, "code-full", user_id=None)
        engine.ingest(s, scan1, t, [raw("a", "a.py:1"), raw("b", "b.py:2", cwe="CWE-78"),
                                    raw("b2", "b.py:2", tool="bandit", cwe="CWE-78", sev="medium")])
        finish(s, scan1, tools_ok=[j.tool for j in scan1.jobs])
        findings = s.scalars(select(Finding)).all()
        assert len(findings) == 2  # semgrep + bandit duplicate merged
        merged = [f for f in findings if "bandit" in f.tools][0]
        assert merged.severity == "high" and sorted(merged.tools) == ["bandit", "semgrep"]
        assert scan1.status == "completed" and scan1.summary["priority"]["P2"] == 2

        scan2 = engine.create_scan(s, t, "code-full", user_id=None)
        engine.ingest(s, scan2, t, [raw("a", "a.py:1")])
        finish(s, scan2, tools_ok=[j.tool for j in scan2.jobs])
        statuses = {f.rule_id: f.status for f in s.scalars(select(Finding))}
        assert statuses == {"a": "open", "b": "fixed"}

        scan3 = engine.create_scan(s, t, "code-full", user_id=None)
        engine.ingest(s, scan3, t, [raw("a", "a.py:1"), raw("b", "b.py:2", cwe="CWE-78")])
        finish(s, scan3, tools_ok=[j.tool for j in scan3.jobs])
        f = s.scalars(select(Finding).where(Finding.rule_id == "b")).one()
        assert f.status == "open" and f.regression


def test_failed_tool_never_closes_its_findings(settings):
    with session_scope() as s:
        t = setup_target(s)
        scan1 = engine.create_scan(s, t, "code-full", user_id=None)
        engine.ingest(s, scan1, t, [raw("a")])
        finish(s, scan1, tools_ok=[j.tool for j in scan1.jobs])
        scan2 = engine.create_scan(s, t, "code-full", user_id=None)
        finish(s, scan2, tools_ok=["bandit"])  # semgrep failed this time
        assert s.scalars(select(Finding)).one().status == "open"
        assert scan2.status == "partial"


def test_active_scan_of_blocked_host_is_refused(settings):
    with session_scope() as s:
        t = setup_target(s, kind="url", ref="https://www.irctc.co.in/")
        try:
            engine.create_scan(s, t, "dast-baseline", user_id=None)
            raise AssertionError("should have been refused")
        except engine.ScanRefused as exc:
            assert "permanent block list" in str(exc)
        assert s.scalars(select(Job)).all() == []


def test_jobs_go_to_the_right_queues(settings):
    with session_scope() as s:
        t = setup_target(s, kind="container", ref="web")
        scan = engine.create_scan(s, t, "container-full", user_id=None)
        assert {j.queue for j in scan.jobs} == {"runtime"}
        job = engine.claim_job(s, "runtime")
        assert job.status == "running" and scan.status == "running"
        assert engine.claim_job(s, "code") is None


def test_run_job_records_job_tool_name_for_lifecycle(settings, monkeypatch):
    from vapt.scanners import base

    calls = {"n": 0}

    def fake(ctx):
        calls["n"] += 1
        items = [] if calls["n"] > 1 else [RawFinding(category="image", tool="trivy", rule_id="CVE-1", title="x",
                                                      severity="high", cve="CVE-1", package="p",
                                                      installed_version="1")]
        return base.ToolResult(items)

    monkeypatch.setitem(base.REGISTRY, "trivy-image", ("runtime", fake))
    monkeypatch.setitem(base.REGISTRY, "dockle", ("runtime", lambda ctx: base.ToolResult([])))
    with session_scope() as s:
        t = setup_target(s, kind="image", ref="demo:1")
        for _ in range(2):
            scan = engine.create_scan(s, t, "image", user_id=None)
            for job in scan.jobs:
                engine.run_job(s, job)
            engine.finalize_scan_if_done(s, scan.id)
        f = s.scalars(select(Finding)).one()
        assert f.tools == ["trivy-image"] and f.status == "fixed"
