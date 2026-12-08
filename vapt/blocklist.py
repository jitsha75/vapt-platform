"""Permanent block list of hosts the platform must never actively test.

Government, military, notified Critical Information Infrastructure (IT Act
s.70) and public sector enterprises. There is deliberately no allowlist, no
override flag and no admin bypass: if a host matches, active scanning is
refused, whatever authorisation is on file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path

from vapt.config import get_settings


@dataclass(frozen=True)
class BlockList:
    domains: frozenset[str]  # block the domain and every subdomain
    suffixes: tuple[str, ...]  # ".gov.in" style
    patterns: tuple[re.Pattern, ...]

    def match(self, host: str) -> str | None:
        """Return the rule that blocks ``host``, or None."""
        host = normalise_host(host)
        if not host:
            return None
        labels = host.split(".")
        for i in range(len(labels)):
            candidate = ".".join(labels[i:])
            if candidate in self.domains:
                return candidate
        for suffix in self.suffixes:
            if host.endswith(suffix) or host == suffix[1:]:
                return suffix
        for pat in self.patterns:
            if pat.search(host):
                return f"regex:{pat.pattern}"
        return None


def normalise_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        # Compare internationalised names in their ASCII (punycode) form.
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return host


def parse(lines) -> tuple[set[str], set[str], list[re.Pattern]]:
    domains: set[str] = set()
    suffixes: set[str] = set()
    patterns: list[re.Pattern] = []
    for raw in lines:
        line = raw.split("#", 1)[0].strip() if not raw.strip().startswith("regex:") else raw.strip()
        if not line:
            continue
        if line.startswith("regex:"):
            patterns.append(re.compile(line[len("regex:"):], re.IGNORECASE))
        elif line.startswith("."):
            suffixes.add(line.lower())
        else:
            domains.add(normalise_host(line))
    return domains, suffixes, patterns


@lru_cache
def load() -> BlockList:
    text = resources.files("vapt").joinpath("data/blocklist.txt").read_text()
    domains, suffixes, patterns = parse(text.splitlines())
    extra: Path | None = get_settings().extra_blocklist_file
    if extra and Path(extra).exists():
        d2, s2, p2 = parse(Path(extra).read_text().splitlines())
        domains |= d2
        suffixes |= s2
        patterns += p2
    return BlockList(frozenset(domains), tuple(sorted(suffixes)), tuple(patterns))


def blocked_rule(host: str) -> str | None:
    return load().match(host)
