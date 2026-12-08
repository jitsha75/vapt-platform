"""Report generation: HTML (screen), PDF (WeasyPrint), SARIF and CSV."""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from vapt import __version__
from vapt.models import Finding, FindingStatus, Project, Scan, Target

env = Environment(loader=PackageLoader("vapt", "web/templates"), autoescape=select_autoescape())
PRIO = ["P1", "P2", "P3", "P4"]
SEVS = ["critical", "high", "medium", "low", "info"]


def project_findings(session: Session, project: Project, include_closed: bool = False) -> list[Finding]:
    q = select(Finding).join(Target).where(Target.project_id == project.id)
    if not include_closed:
        q = q.where(Finding.status == FindingStatus.open.value)
    return list(session.scalars(q.order_by(Finding.priority, Finding.severity, Finding.id)))


def report_context(session: Session, project: Project, prepared_by: str) -> dict:
    findings = project_findings(session, project)
    targets = {t.id: t for t in project.targets}
    scans = list(session.scalars(select(Scan).join(Target).where(Target.project_id == project.id)
                                 .order_by(Scan.id.desc())))
    fixed = session.scalars(select(Finding).join(Target).where(
        Target.project_id == project.id, Finding.status == FindingStatus.fixed.value)
        .order_by(Finding.last_seen.desc())).all()
    by_prio = Counter(f.priority for f in findings)
    by_sev = Counter(f.severity for f in findings)
    by_owasp = Counter(f.owasp for f in findings if f.owasp)
    by_cat = Counter(f.category for f in findings)
    top = [f for f in findings if f.priority in ("P1", "P2")][:10]
    detailed = [f for f in findings if f.priority != "P4"]
    backlog = [f for f in findings if f.priority == "P4"]
    tools = sorted({(j.tool, j.tool_version) for s in scans for j in s.jobs if j.status == "done"})
    return {
        "project": project, "findings": findings, "targets": targets, "scans": scans[:20],
        "fixed": fixed[:50], "fixed_total": len(fixed),
        "by_prio": {p: by_prio.get(p, 0) for p in PRIO}, "by_sev": {s: by_sev.get(s, 0) for s in SEVS},
        "by_owasp": sorted(by_owasp.items()), "detailed": detailed, "backlog": backlog, "by_cat": sorted(by_cat.items()), "top": top, "tools": tools,
        "generated": datetime.now(timezone.utc), "prepared_by": prepared_by, "version": __version__,
        "kev_count": sum(1 for f in findings if f.kev),
        "secrets_count": by_cat.get("secret", 0),
    }


STATIC = Path(__file__).parent / "web" / "static"


def render_html(ctx: dict, css_href: str = "/static/report.css") -> str:
    return env.get_template("report.html").render(css_href=css_href, **ctx)


def render_pdf(ctx: dict) -> bytes:
    from weasyprint import HTML

    html = render_html(ctx, css_href="report.css")
    return HTML(string=html, base_url=str(STATIC) + "/").write_pdf()


SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings: list[Finding]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f.rule_id or f.cve or f.title[:60]
        rules.setdefault(rid, {"id": rid, "name": f.title[:120], "shortDescription": {"text": f.title[:200]},
                               "properties": {"tags": [t for t in (f.cwe, f.owasp, f.category) if t]}})
        path, _, line = f.location.rpartition(":")
        loc = {"physicalLocation": {"artifactLocation": {"uri": path or f.location}}}
        if line.isdigit():
            loc["physicalLocation"]["region"] = {"startLine": int(line)}
        results.append({
            "ruleId": rid, "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.title} ({f.priority}: {f.priority_reason})"},
            "locations": [loc], "partialFingerprints": {"vaptFingerprint/v1": f.fingerprint},
            "properties": {"priority": f.priority, "severity": f.severity, "cve": f.cve, "epss": f.epss,
                           "kev": f.kev, "tools": f.tools},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "vapt-platform", "version": __version__,
                                      "rules": list(rules.values())}}, "results": results}],
    }


def to_csv(findings: list[Finding], targets: dict[int, Target]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "priority", "severity", "title", "category", "target", "location", "cve", "cwe", "owasp",
                "package", "installed", "fixed_in", "epss", "kev", "tools", "status", "first_seen", "last_seen"])
    for f in findings:
        t = targets.get(f.target_id)
        w.writerow([f.id, f.priority, f.severity, f.title, f.category, t.name if t else f.target_id, f.location,
                    f.cve, f.cwe, f.owasp, f.package, f.installed_version, f.fixed_version,
                    "" if f.epss is None else f"{f.epss:.4f}", "yes" if f.kev else "", "+".join(f.tools or []),
                    f.status, f.first_seen.date(), f.last_seen.date()])
    return buf.getvalue()
