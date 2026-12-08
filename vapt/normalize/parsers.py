"""Parsers: raw tool output -> list[RawFinding].

Each parser takes the tool's JSON (already loaded) and a ``base`` path prefix
to strip from file paths so locations are relative to the uploaded project.
"""

from __future__ import annotations

import html
import json
import re

from vapt.normalize import RawFinding, norm_cwe, redact, severity_from_cvss


def _rel(path: str, base: str = "") -> str:
    path = path or ""
    if base and path.startswith(base):
        path = path[len(base):]
    return path.lstrip("/")


def _strip_html(text: str) -> str:
    text = re.sub(r"<\s*/?p\s*>", "\n", text or "")
    text = re.sub(r"<[^>]+>", "", text)
    return html.unescape(text).strip()


def _read_lines(path: str, start: int | None, end: int | None, limit: int = 6) -> str:
    """Read the matched lines from the scanned file (it is still on disk while
    the job runs) because newer Semgrep versions no longer return them."""
    if not path or not start:
        return ""
    try:
        with open(path, errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return ""
    end = min(end or start, start + limit - 1)
    return "".join(lines[start - 1:end]).rstrip()[:1000]


# ---------------------------------------------------------------- SAST ----

SEMGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def parse_semgrep(data: dict, base: str = "") -> list[RawFinding]:
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        sev = meta.get("impact") or SEMGREP_SEV.get(extra.get("severity", ""), "medium")
        if str(meta.get("severity", "")).lower() in {"critical", "high", "medium", "low"}:
            sev = meta["severity"]
        line = r.get("start", {}).get("line")
        snippet = extra.get("lines", "")
        if not snippet or snippet == "requires login":
            snippet = _read_lines(r.get("path", ""), line, r.get("end", {}).get("line"))
        refs = meta.get("references", []) or []
        out.append(RawFinding(
            category="sast", tool="semgrep", rule_id=r.get("check_id", "").rsplit(".", 1)[-1],
            title=meta.get("title") or extra.get("message", "")[:200] or r.get("check_id", ""),
            description=extra.get("message", ""), remediation=meta.get("fix", "") or extra.get("fix", "") or "",
            severity=sev, cwe=norm_cwe(meta.get("cwe")),
            location=f"{_rel(r.get('path', ''), base)}:{line}", line=line,
            snippet=snippet, evidence=snippet[:500],
            references=refs if isinstance(refs, list) else [refs],
        ))
    return out


def parse_bandit(data: dict, base: str = "") -> list[RawFinding]:
    out = []
    for r in data.get("results", []):
        if r.get("issue_confidence") == "LOW" and r.get("issue_severity") == "LOW":
            continue  # pure noise
        cwe = (r.get("issue_cwe") or {}).get("id")
        line = r.get("line_number")
        code = r.get("code", "")
        out.append(RawFinding(
            category="sast", tool="bandit", rule_id=f"{r.get('test_id')}:{r.get('test_name')}",
            title=r.get("issue_text", ""), description=r.get("issue_text", ""),
            severity=r.get("issue_severity", "medium"), cwe=norm_cwe(cwe),
            location=f"{_rel(r.get('filename', ''), base)}:{line}", line=line,
            snippet=re.sub(r"^\s*\d+\s", "", code, flags=re.M), evidence=code[:500],
            references=[r["more_info"]] if r.get("more_info") else [],
        ))
    return out


# ------------------------------------------------------------- secrets ----

def parse_gitleaks(data: list, base: str = "") -> list[RawFinding]:
    out = []
    for r in data or []:
        secret = r.get("Secret", "")
        line = r.get("StartLine")
        out.append(RawFinding(
            category="secret", tool="gitleaks", rule_id=r.get("RuleID", ""),
            title=f"Hard-coded secret: {r.get('Description') or r.get('RuleID')}",
            description="A credential or key is stored in source code. Anyone with the code can use it.",
            remediation="Revoke and rotate the secret now, remove it from the code and history, "
                        "and load it from a secrets manager or environment variable.",
            severity="high", cwe="CWE-798",
            location=f"{_rel(r.get('File', ''), base)}:{line}", line=line,
            snippet=secret, evidence=redact(secret),
        ))
    return out


# --------------------------------------------------------------- trivy ----

def _trivy_cvss(v: dict) -> float | None:
    best = None
    for src in (v.get("CVSS") or {}).values():
        for key in ("V40Score", "V3Score", "V2Score"):
            score = src.get(key)
            if score:
                best = max(best or 0, float(score))
                break
    return best


def parse_trivy(data: dict, base: str = "", category: str = "sca") -> list[RawFinding]:
    """Trivy fs/image JSON. ``category`` is sca (code) or image (container)."""
    out = []
    for res in data.get("Results", []) or []:
        target = _rel(res.get("Target", ""), base)
        for v in res.get("Vulnerabilities", []) or []:
            cvss = _trivy_cvss(v)
            sev = v.get("Severity", "") or severity_from_cvss(cvss)
            out.append(RawFinding(
                category=category, tool="trivy", rule_id=v.get("VulnerabilityID", ""),
                title=f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('Title') or v.get('VulnerabilityID')}",
                description=v.get("Description", "")[:4000],
                remediation=(f"Upgrade {v.get('PkgName')} to {v.get('FixedVersion')}." if v.get("FixedVersion")
                             else "No fixed version yet. Assess exposure, mitigate, or replace the package."),
                severity=sev, cvss=cvss, cve=v.get("VulnerabilityID", ""), cwe=norm_cwe(v.get("CweIDs")),
                location=target, package=v.get("PkgName", ""),
                installed_version=v.get("InstalledVersion", ""), fixed_version=v.get("FixedVersion", "") or "",
                references=([v["PrimaryURL"]] if v.get("PrimaryURL") else []) + (v.get("References") or [])[:4],
            ))
        for m in res.get("Misconfigurations", []) or []:
            if m.get("Status") and m.get("Status") != "FAIL":
                continue
            cause = m.get("CauseMetadata") or {}
            line = cause.get("StartLine")
            out.append(RawFinding(
                category="iac" if category == "sca" else "posture", tool="trivy",
                rule_id=m.get("AVDID") or m.get("ID", ""), title=m.get("Title", ""),
                description=f"{m.get('Description', '')}\n{m.get('Message', '')}".strip(),
                remediation=m.get("Resolution", ""), severity=m.get("Severity", "medium"),
                location=f"{target}:{line}" if line else target, line=line,
                references=m.get("References", [])[:4],
            ))
        for s in res.get("Secrets", []) or []:
            line = s.get("StartLine")
            match = s.get("Match", "")
            out.append(RawFinding(
                category="secret", tool="trivy", rule_id=s.get("RuleID", ""),
                title=f"Hard-coded secret: {s.get('Title') or s.get('RuleID')}",
                description="A credential or key is stored in " + ("the image" if category == "image" else "source code") + ".",
                remediation="Revoke and rotate the secret, remove it, and inject it at runtime instead.",
                severity=s.get("Severity", "high"), cwe="CWE-798",
                location=f"{target}:{line}", line=line, snippet=match, evidence=redact(match),
            ))
    return out


# ----------------------------------------------------------------- IaC ----

def parse_checkov(data, base: str = "") -> list[RawFinding]:
    reports = data if isinstance(data, list) else [data]
    out = []
    for rep in reports:
        for c in (rep.get("results") or {}).get("failed_checks", []) or []:
            lines = c.get("file_line_range") or [None]
            path = _rel(c.get("file_path", ""), base)
            out.append(RawFinding(
                category="iac", tool="checkov", rule_id=c.get("check_id", ""),
                title=c.get("check_name", ""), description=f"Resource: {c.get('resource', '')}",
                remediation=c.get("guideline") or "", severity=c.get("severity") or "medium",
                location=f"{path}:{lines[0]}" if lines[0] else path, line=lines[0],
                evidence=c.get("resource", ""),
                references=[c["guideline"]] if c.get("guideline") else [],
            ))
    return out


HADOLINT_SEV = {"error": "medium", "warning": "low", "info": "info", "style": "info"}


def parse_hadolint(data: list, base: str = "") -> list[RawFinding]:
    out = []
    for r in data or []:
        if r.get("level") == "style":
            continue
        code = r.get("code", "")
        out.append(RawFinding(
            category="iac", tool="hadolint", rule_id=code, title=f"Dockerfile: {r.get('message', '')}",
            severity=HADOLINT_SEV.get(r.get("level", ""), "low"),
            location=f"{_rel(r.get('file', ''), base)}:{r.get('line')}", line=r.get("line"),
            references=[f"https://github.com/hadolint/hadolint/wiki/{code}"] if code.startswith("DL") else [],
        ))
    return out


# ----------------------------------------------------------- container ----

DOCKLE_SEV = {"FATAL": "high", "WARN": "medium", "INFO": "low"}


def parse_dockle(data: dict, image: str = "") -> list[RawFinding]:
    out = []
    for d in data.get("details", []) or []:
        level = d.get("level", "")
        if level not in DOCKLE_SEV:
            continue
        alerts = d.get("alerts") or []
        evidence = "; ".join(alerts)[:1000]
        if d.get("code") in {"CIS-DI-0010", "DKL-DI-0005"} or "secret" in d.get("title", "").lower():
            evidence = "Matched variable or file names: " + ", ".join(
                re.split(r"[:=]", a)[0].strip() for a in alerts)[:500]
        out.append(RawFinding(
            category="posture", tool="dockle", rule_id=d.get("code", ""), title=d.get("title", ""),
            severity=DOCKLE_SEV[level], location=image, evidence=evidence,
            references=[f"https://github.com/goodwithtech/dockle/blob/master/CHECKPOINT.md#{d.get('code', '').lower()}"],
        ))
    return out


# ---------------------------------------------------------------- DAST ----

ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def parse_zap(data: dict, target_url: str = "") -> list[RawFinding]:
    out = []
    for site in data.get("site", []) or []:
        for a in site.get("alerts", []) or []:
            instances = a.get("instances", []) or []
            first = instances[0] if instances else {}
            uri = first.get("uri", site.get("@name", target_url))
            path = re.sub(r"\?.*$", "", uri)
            out.append(RawFinding(
                category="dast", tool="zap", rule_id=str(a.get("pluginid", "")),
                title=a.get("name") or a.get("alert", ""),
                description=_strip_html(a.get("desc", "")), remediation=_strip_html(a.get("solution", "")),
                severity=ZAP_RISK.get(str(a.get("riskcode", "1")), "low"),
                cwe=f"CWE-{a['cweid']}" if str(a.get("cweid", "")).isdigit() and a.get("cweid") not in ("0", "-1") else "",
                location=f"{first.get('method', 'GET')} {path}" + (f" [{first['param']}]" if first.get("param") else ""),
                evidence=(first.get("evidence") or first.get("attack") or "")[:500]
                         + (f"\n(+{len(instances) - 1} more URLs)" if len(instances) > 1 else ""),
                references=[u for u in _strip_html(a.get("reference", "")).split("\n") if u.startswith("http")][:4],
                confirmed=True,
            ))
    return out


def parse_nuclei(lines: list[dict]) -> list[RawFinding]:
    out = []
    for r in lines:
        info = r.get("info", {}) or {}
        cls = info.get("classification", {}) or {}
        cves = cls.get("cve-id") or []
        refs = info.get("reference") or []
        out.append(RawFinding(
            category="dast", tool="nuclei", rule_id=r.get("template-id", ""),
            title=info.get("name", r.get("template-id", "")),
            description=info.get("description", "") or "", remediation=info.get("remediation", "") or "",
            severity=info.get("severity", "info"), cvss=cls.get("cvss-score"),
            cve=(cves[0].upper() if cves else ""), cwe=norm_cwe(cls.get("cwe-id")),
            location=re.sub(r"\?.*$", "", r.get("matched-at", "") or r.get("host", "")),
            evidence=", ".join(r.get("extracted-results") or [])[:500] or (r.get("matcher-name") or ""),
            references=refs if isinstance(refs, list) else [refs],
            confirmed=True,
        ))
    return out


def load_jsonl(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows
