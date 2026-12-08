"""Scanners for images, running containers and web apps (queue: runtime).

The runtime worker talks to the local Docker daemon. Active tests (ZAP,
Nuclei) run in their own short-lived sibling containers, and only after the
scope gate has approved the target when the scan was created. The gate is
checked again here, right before traffic is sent, so a block-list update or
an expired authorisation takes effect immediately.
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse, urlunparse

from vapt.normalize import RawFinding, parsers
from vapt.scanners.base import JobContext, ToolError, ToolResult, run, tool, version_of
from vapt.scope import blocked_reason, host_of


def _docker():
    import docker

    return docker.from_env(timeout=120)


def _image_of(ctx: JobContext) -> str:
    if ctx.target_kind == "image":
        return ctx.target_ref
    if ctx.target_kind == "container":
        c = _docker().containers.get(ctx.target_ref)
        return c.image.tags[0] if c.image.tags else c.image.id
    raise ToolError(f"no image for target kind {ctx.target_kind}")


# -------------------------------------------------------------- images ----

@tool("trivy-image", queue="runtime")
def trivy_image(ctx: JobContext) -> ToolResult:
    image = _image_of(ctx)
    out = ctx.raw_path(f"trivy-image-{ctx.job_id}.json")
    cache = ctx.settings.data_dir / "cache" / "trivy-runtime"
    # OS packages with no fix available are mostly noise for developers;
    # set the scan option include_unfixed to report them anyway.
    unfixed = [] if ctx.options.get("include_unfixed") else ["--ignore-unfixed"]
    # On a hosted install, never read images from the server's own Docker
    # daemon: pull from the registry only.
    sources = "docker,remote" if ctx.settings.allow_local_targets else "remote"
    run(["trivy", "image", "--quiet", "--format", "json", "--output", str(out), "--cache-dir", str(cache),
         "--scanners", "vuln,secret", "--image-src", sources, *unfixed, image],
        timeout=ctx.settings.tool_timeout)
    data = json.loads(out.read_text() or "{}")
    return ToolResult(parsers.parse_trivy(data, category="image"), str(out), version_of(["trivy", "--version"]))


@tool("dockle", queue="runtime")
def dockle(ctx: JobContext) -> ToolResult:
    image = _image_of(ctx)
    out = ctx.raw_path(f"dockle-{ctx.job_id}.json")
    run(["dockle", "--format", "json", "--output", str(out), "--exit-code", "0", "--timeout", "10m", image],
        timeout=ctx.settings.tool_timeout)
    data = json.loads(out.read_text() or "{}")
    return ToolResult(parsers.parse_dockle(data, image=image), str(out), version_of(["dockle", "--version"]))


# ---------------------------------------------------- container posture ----

DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO"}
SENSITIVE_MOUNTS = {"/", "/etc", "/root", "/var/run/docker.sock", "/run/docker.sock", "/proc", "/sys", "/boot",
                    "/var/lib/docker", "/home"}
SECRET_NAME = re.compile(r"(pass(word)?|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key)", re.I)


def posture_checks(attrs: dict, name: str) -> list[RawFinding]:
    """CIS Docker Benchmark style checks on ``docker inspect`` output."""
    hc = attrs.get("HostConfig", {}) or {}
    cfg = attrs.get("Config", {}) or {}
    loc = f"container {name}"
    out: list[RawFinding] = []

    def add(rule, title, sev, desc, fix, evidence="", cwe=""):
        out.append(RawFinding(category="posture", tool="docker-inspect", rule_id=rule, title=title, severity=sev,
                              description=desc, remediation=fix, location=loc, evidence=evidence, cwe=cwe))

    if hc.get("Privileged"):
        add("CIS-5.4", "Container runs in privileged mode", "critical",
            "A privileged container has nearly full access to the host. A compromise of the app is a compromise "
            "of the server.", "Remove --privileged and grant only the specific capabilities the app needs.",
            cwe="CWE-250")
    user = (cfg.get("User") or "").strip()
    if user in ("", "0", "root", "0:0", "root:root"):
        add("CIS-4.1", "Container process runs as root", "medium",
            "If the app is compromised, the attacker is root inside the container, which makes escapes easier.",
            "Add a non-root USER in the Dockerfile or run with --user.", cwe="CWE-250")
    caps = {c.upper().replace("CAP_", "") for c in (hc.get("CapAdd") or [])}
    bad = caps & DANGEROUS_CAPS
    if bad:
        add("CIS-5.3", "Dangerous Linux capabilities added", "high",
            "Extra kernel capabilities widen what an attacker can do on the host.",
            "Drop these capabilities unless strictly required; prefer --cap-drop ALL plus a minimal --cap-add.",
            evidence=", ".join(sorted(bad)), cwe="CWE-250")
    for m in attrs.get("Mounts", []) or []:
        src = (m.get("Source") or "").rstrip("/") or "/"
        if src in SENSITIVE_MOUNTS or src.endswith("docker.sock"):
            sev = "critical" if "docker.sock" in src else "high"
            add("CIS-5.5", f"Sensitive host path mounted: {src}", sev,
                "Mounting host system paths (or the Docker socket) lets a compromised container control the host.",
                "Remove the mount, or mount a narrower path read-only.",
                evidence=f"{src} -> {m.get('Destination')} ({'rw' if m.get('RW') else 'ro'})", cwe="CWE-668")
    if hc.get("NetworkMode") == "host":
        add("CIS-5.9", "Container shares the host network", "medium",
            "The container can reach every host interface and service bound to localhost.",
            "Use a bridge or user-defined network and publish only required ports.", cwe="CWE-668")
    if hc.get("PidMode") == "host":
        add("CIS-5.15", "Container shares the host PID namespace", "high",
            "Processes on the host are visible to, and can be signalled from, the container.",
            "Remove --pid=host.", cwe="CWE-668")
    if not hc.get("Memory"):
        add("CIS-5.10", "No memory limit set", "low",
            "A runaway or attacked process can exhaust host memory and take down other services.",
            "Set a memory limit (--memory or deploy.resources.limits.memory).", cwe="CWE-770")
    if not hc.get("ReadonlyRootfs"):
        add("CIS-5.12", "Root filesystem is writable", "low",
            "An attacker can modify binaries or drop tools inside the container.",
            "Run with --read-only and mount writable tmpfs or volumes only where needed.", cwe="CWE-732")
    sec_opts = hc.get("SecurityOpt") or []
    if not any("no-new-privileges" in s for s in sec_opts):
        add("CIS-5.25", "no-new-privileges is not set", "low",
            "setuid binaries inside the container can still raise privileges.",
            "Run with --security-opt no-new-privileges:true.", cwe="CWE-269")
    if any(s in ("seccomp=unconfined", "seccomp:unconfined", "apparmor=unconfined", "apparmor:unconfined")
           for s in sec_opts):
        add("CIS-5.21", "Seccomp or AppArmor profile disabled", "high",
            "Kernel attack surface is fully exposed to the container.", "Remove the unconfined security option.",
            cwe="CWE-693")
    for port, binds in (hc.get("PortBindings") or {}).items():
        for b in binds or []:
            if b.get("HostIp") in ("", "0.0.0.0", "::"):
                add("CIS-5.13", f"Port {port} published on all host interfaces", "low",
                    "The service is reachable from any network the host is on, not just this machine.",
                    "Bind to 127.0.0.1 for local-only services (-p 127.0.0.1:PORT:PORT).",
                    evidence=f"{b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort')} -> {port}", cwe="CWE-668")
    names = sorted({e.split("=", 1)[0] for e in (cfg.get("Env") or []) if SECRET_NAME.search(e.split("=", 1)[0])})
    if names:
        # Never record the values, only the variable names.
        add("SEC-ENV", "Secrets passed as plain environment variables", "medium",
            "Environment variables are visible through docker inspect, process listings and crash dumps.",
            "Use Docker secrets or a secrets manager and mount them as files.",
            evidence="Variables: " + ", ".join(names), cwe="CWE-526")
    if not cfg.get("Healthcheck"):
        add("CIS-4.6", "No health check defined", "info",
            "Without a health check, failures go unnoticed and unhealthy containers keep serving traffic.",
            "Add a HEALTHCHECK instruction.")
    return out


@tool("container-posture", queue="runtime")
def container_posture(ctx: JobContext) -> ToolResult:
    c = _docker().containers.get(ctx.target_ref)
    attrs = c.attrs
    out = ctx.raw_path(f"inspect-{ctx.job_id}.json")
    redacted = json.loads(json.dumps(attrs))
    env = redacted.get("Config", {}).get("Env") or []
    redacted.setdefault("Config", {})["Env"] = [e.split("=", 1)[0] + "=<redacted>" for e in env]
    out.write_text(json.dumps(redacted, indent=1))
    return ToolResult(posture_checks(attrs, c.name), str(out), "docker inspect")


# ---------------------------------------------------------------- DAST ----

def _dast_endpoint(ctx: JobContext) -> tuple[str, dict]:
    """Work out the URL a sibling scanner container should hit, and how to
    attach it to the network. Returns (url, docker run kwargs)."""
    if ctx.target_kind == "container":
        c = _docker().containers.get(ctx.target_ref)
        port = ctx.options.get("port")
        if not port:
            exposed = list((c.attrs.get("Config", {}).get("ExposedPorts") or {}).keys())
            if not exposed:
                raise ToolError("container exposes no port; set the port on the scan")
            port = exposed[0].split("/")[0]
        scheme = ctx.options.get("scheme", "http")
        path = ctx.options.get("path", "/")
        # Join the target container's network namespace so localhost is the app.
        return f"{scheme}://localhost:{port}{path}", {"network_mode": f"container:{c.id}"}

    url = ctx.target_ref
    host = host_of(url)
    if host in ("localhost", "127.0.0.1", "::1"):
        p = urlparse(url)
        netloc = "host.docker.internal" + (f":{p.port}" if p.port else "")
        return urlunparse(p._replace(netloc=netloc)), {"extra_hosts": {"host.docker.internal": "host-gateway"}}
    return url, {}


def _recheck(ctx: JobContext) -> None:
    if ctx.target_kind == "url":
        reason = blocked_reason(host_of(ctx.target_ref))
        if reason:
            raise ToolError(f"refused: {reason}")


def _run_container(image: str, command: list[str], *, timeout: int, **kwargs) -> tuple[int, str]:
    client = _docker()
    try:
        client.images.get(image)
    except Exception:
        client.images.pull(image)
    container = client.containers.run(image, command, detach=True, **kwargs)
    try:
        deadline = time.time() + timeout
        while time.time() < deadline:
            container.reload()
            if container.status in ("exited", "dead"):
                break
            time.sleep(3)
        else:
            container.kill()
            raise ToolError(f"{image} timed out after {timeout}s")
        code = container.wait(timeout=30).get("StatusCode", 1)
        logs = container.logs(stdout=True, stderr=True).decode(errors="replace")
        return code, logs
    finally:
        try:
            container.remove(force=True)
        except Exception:
            pass


@tool("zap-baseline", queue="runtime")
def zap_baseline(ctx: JobContext) -> ToolResult:
    """Passive scan: spider plus passive rules. No attack payloads are sent."""
    _recheck(ctx)
    url, net = _dast_endpoint(ctx)
    name = f"zap-{ctx.job_id}.json"
    zap_dir = ctx.settings.zap_dir
    zap_dir.mkdir(parents=True, exist_ok=True)
    zap_dir.chmod(0o777)  # ZAP runs as uid 1000
    out = zap_dir / name
    minutes = str(int(ctx.options.get("spider_minutes", 2)))
    code, logs = _run_container(
        ctx.settings.zap_image,
        ["zap-baseline.py", "-t", url, "-J", name, "-I", "-m", minutes, "-T", "10",
         "-z", "-silent"],  # -silent: no update checks or call-home from client networks,
        timeout=min(ctx.settings.tool_timeout, 1800),
        volumes={ctx.settings.zap_volume: {"bind": "/zap/wrk", "mode": "rw"}},
        mem_limit="2g", **net,
    )
    if not out.exists():
        raise ToolError(f"ZAP produced no report (exit {code}): {logs[-1500:]}")
    data = json.loads(out.read_text())
    final = ctx.raw_path(name)
    final.write_text(out.read_text())
    out.unlink(missing_ok=True)
    out = final
    return ToolResult(parsers.parse_zap(data, target_url=url), str(out), ctx.settings.zap_image,
                      note=f"scanned {url}")


@tool("nuclei", queue="runtime")
def nuclei(ctx: JobContext) -> ToolResult:
    """Template checks for known CVEs, exposures and misconfigurations.
    Intrusive, fuzzing and denial-of-service templates are excluded."""
    _recheck(ctx)
    url, net = _dast_endpoint(ctx)
    code, logs = _run_container(
        ctx.settings.nuclei_image,
        ["-u", url, "-jsonl", "-silent", "-nc", "-duc", "-rate-limit", "50", "-timeout", "10",
         "-severity", "low,medium,high,critical", "-etags", "dos,fuzz,intrusive,bruteforce"],
        timeout=ctx.settings.tool_timeout,
        volumes={ctx.settings.nuclei_volume: {"bind": "/root", "mode": "rw"}},
        mem_limit="1g", **net,
    )
    out = ctx.raw_path(f"nuclei-{ctx.job_id}.jsonl")
    out.write_text(logs)
    rows = parsers.load_jsonl(logs)
    if code not in (0, 1) and not rows:
        raise ToolError(f"nuclei exited with {code}: {logs[-800:]}")
    lowered = logs.lower()
    if not rows and ("no templates" in lowered or "could not download" in lowered
                     or "failed to install" in lowered or "templates loaded for current scan: 0" in lowered):
        raise ToolError("nuclei has no templates; check that the worker can reach github.com: " + logs[-800:])
    return ToolResult(parsers.parse_nuclei(rows), str(out), ctx.settings.nuclei_image, note=f"scanned {url}")


IMAGE_TOOLS = ["trivy-image", "dockle"]
CONTAINER_TOOLS = ["container-posture", "trivy-image", "dockle"]
DAST_TOOLS = ["zap-baseline", "nuclei"]
