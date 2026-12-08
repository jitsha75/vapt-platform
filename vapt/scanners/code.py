"""Static scanners for uploaded source code (queue: code).

None of these tools execute the uploaded code; they only read it.
"""

from __future__ import annotations

import json
from importlib import resources

from vapt.normalize import parsers
from vapt.scanners.base import JobContext, ToolResult, ToolSkipped, files_matching, run, tool, version_of


def _src(ctx: JobContext):
    assert ctx.source_dir is not None
    return ctx.source_dir


@tool("semgrep", queue="code")
def semgrep(ctx: JobContext) -> ToolResult:
    src = _src(ctx)
    rules = str(resources.files("vapt").joinpath("rules"))
    out = ctx.raw_path(f"semgrep-{ctx.job_id}.json")
    # Only our own rule pack: Semgrep registry rules are not licensed for use
    # inside a commercial hosted service.
    run(["semgrep", "scan", "--config", rules, "--json", "--output", str(out), "--metrics=off",
         "--disable-version-check", "--timeout", "60", "--max-target-bytes", "2000000", "--quiet", str(src)],
        timeout=ctx.settings.tool_timeout, ok_codes=(0, 1))
    data = json.loads(out.read_text() or "{}")
    return ToolResult(parsers.parse_semgrep(data, base=str(src)), str(out), version_of(["semgrep", "--version"]))


@tool("bandit", queue="code")
def bandit(ctx: JobContext) -> ToolResult:
    src = _src(ctx)
    if not files_matching(src, ".py"):
        raise ToolSkipped("no Python files")
    out = ctx.raw_path(f"bandit-{ctx.job_id}.json")
    # Skip pure "this module was imported" notices; they are noise in reports.
    run(["bandit", "-r", str(src), "-f", "json", "-o", str(out), "-q", "-s", "B101,B403,B404,B603,B607",
         "-x", ",".join(["*/tests/*", "*/test/*", "*/.venv/*", "*/venv/*", "*/site-packages/*"])],
        timeout=ctx.settings.tool_timeout, ok_codes=(0, 1))
    data = json.loads(out.read_text() or "{}")
    return ToolResult(parsers.parse_bandit(data, base=str(src)), str(out), version_of(["bandit", "--version"]))


@tool("gitleaks", queue="code")
def gitleaks(ctx: JobContext) -> ToolResult:
    src = _src(ctx)
    out = ctx.raw_path(f"gitleaks-{ctx.job_id}.json")
    # --redact=60 keeps raw output from holding full plaintext secrets while
    # leaving enough to recognise the same secret on the next scan.
    run(["gitleaks", "dir", str(src), "--report-format", "json", "--report-path", str(out),
         "--no-banner", "--exit-code", "0", "--redact=60", "--log-level", "error"],
        timeout=ctx.settings.tool_timeout)
    data = json.loads(out.read_text() or "[]")
    return ToolResult(parsers.parse_gitleaks(data, base=str(src)), str(out), version_of(["gitleaks", "version"]))


@tool("trivy-fs", queue="code")
def trivy_fs(ctx: JobContext) -> ToolResult:
    src = _src(ctx)
    out = ctx.raw_path(f"trivy-fs-{ctx.job_id}.json")
    cache = ctx.settings.data_dir / "cache" / "trivy-code"
    run(["trivy", "fs", "--quiet", "--format", "json", "--output", str(out), "--cache-dir", str(cache),
         "--scanners", "vuln,secret", "--skip-dirs", "**/node_modules", str(src)],
        timeout=ctx.settings.tool_timeout)
    data = json.loads(out.read_text() or "{}")
    return ToolResult(parsers.parse_trivy(data, base=str(src), category="sca"), str(out),
                      version_of(["trivy", "--version"]))


@tool("checkov", queue="code")
def checkov(ctx: JobContext) -> ToolResult:
    src = _src(ctx)
    iac = files_matching(src, ".tf", ".yaml", ".yml", ".json", names=("Dockerfile",))
    if not iac:
        raise ToolSkipped("no infrastructure-as-code files")
    out_dir = ctx.raw_path(f"checkov-{ctx.job_id}")
    out_dir.mkdir(exist_ok=True)
    run(["checkov", "-d", str(src), "-o", "json", "--output-file-path", str(out_dir), "--quiet", "--compact",
         "--skip-download", "--framework", "dockerfile", "kubernetes", "terraform", "helm", "github_actions",
         "cloudformation", "--skip-path", "node_modules"],
        timeout=ctx.settings.tool_timeout, ok_codes=(0, 1), env={"BC_SKIP_MAPPING": "TRUE"})
    report = out_dir / "results_json.json"
    data = json.loads(report.read_text()) if report.exists() else {}
    return ToolResult(parsers.parse_checkov(data, base=str(src)), str(report), version_of(["checkov", "--version"]))


@tool("hadolint", queue="code")
def hadolint(ctx: JobContext) -> ToolResult:
    src = _src(ctx)
    files = [p for p in files_matching(src, ".dockerfile", names=("Dockerfile",)) if "node_modules" not in p.parts]
    if not files:
        raise ToolSkipped("no Dockerfiles")
    out = ctx.raw_path(f"hadolint-{ctx.job_id}.json")
    proc = run(["hadolint", "-f", "json", "--no-fail", *[str(f) for f in files[:200]]],
               timeout=ctx.settings.tool_timeout, ok_codes=(0, 1))
    out.write_text(proc.stdout or "[]")
    data = json.loads(proc.stdout or "[]")
    return ToolResult(parsers.parse_hadolint(data, base=str(src)), str(out), version_of(["hadolint", "--version"]))


CODE_TOOLS = ["semgrep", "bandit", "gitleaks", "trivy-fs", "checkov", "hadolint"]
