"""Shared plumbing for scanner adapters."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from vapt.config import Settings
from vapt.normalize import RawFinding


class ToolError(Exception):
    pass


class ToolSkipped(Exception):
    """Raised when a tool has nothing to scan (e.g. no Python files)."""


@dataclass
class JobContext:
    settings: Settings
    scan_id: int
    job_id: int
    target_kind: str
    target_ref: str
    options: dict
    workdir: Path  # per-scan working directory on the data volume
    source_dir: Path | None = None  # extracted code, for code scans

    def raw_path(self, name: str) -> Path:
        d = self.settings.raw_dir / str(self.scan_id)
        d.mkdir(parents=True, exist_ok=True)
        return d / name


@dataclass
class ToolResult:
    findings: list[RawFinding] = field(default_factory=list)
    raw_path: str = ""
    version: str = ""
    note: str = ""


Adapter = Callable[[JobContext], ToolResult]
REGISTRY: dict[str, tuple[str, Adapter]] = {}  # tool -> (queue, adapter)


def tool(name: str, queue: str):
    def deco(fn: Adapter) -> Adapter:
        REGISTRY[name] = (queue, fn)
        return fn

    return deco


SAFE_ENV_KEYS = {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "DOCKER_HOST", "SSL_CERT_FILE",
                 "REQUESTS_CA_BUNDLE", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy",
                 "http_proxy", "no_proxy"}


def run(cmd: list[str], *, timeout: int, cwd: Path | None = None, ok_codes=(0,),
        env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a scanner CLI with a minimal environment (no app secrets leak in)."""
    base_env = {k: v for k, v in os.environ.items() if k in SAFE_ENV_KEYS}
    base_env.update(QUIET_ENV)
    base_env.update(env or {})
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=base_env,
                              stdin=subprocess.DEVNULL)
    except FileNotFoundError as exc:
        raise ToolError(f"{cmd[0]} is not installed in this worker image") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"{cmd[0]} timed out after {timeout}s") from exc
    if proc.returncode not in ok_codes:
        tail = (proc.stderr or proc.stdout or "")[-1500:]
        raise ToolError(f"{cmd[0]} exited with {proc.returncode}: {tail}")
    return proc


QUIET_ENV = {"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off", "BC_SKIP_MAPPING": "TRUE",
             "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false"}


def version_of(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env={**os.environ, **QUIET_ENV},
                             stdin=subprocess.DEVNULL)
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0][:100] if text else ""
    except Exception:
        return ""


def files_matching(root: Path, *suffixes: str, names: tuple[str, ...] = ()) -> list[Path]:
    hits = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if p.suffix.lower() in suffixes or p.name in names or any(p.name.startswith(n) for n in names):
            hits.append(p)
    return hits
