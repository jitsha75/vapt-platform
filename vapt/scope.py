"""Scope gate: decides whether an active test may run against a target.

Order of checks: the permanent block list first (no override), then cloud
metadata and local-address rules, then a verified, in-date authorisation.

Active tests (ZAP, Nuclei) send attack traffic. Under the IT Act (s.43, s.66,
s.70) that must only happen with the system owner's permission, so every
active scan has to pass ``check_active_target`` first, and the decision is
recorded on the scan.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import secrets
import socket
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlparse

import httpx

from vapt.blocklist import blocked_rule

LOCAL_NAMES = {"localhost", "host.docker.internal", "gateway.docker.internal"}
METADATA_NETS = [
    ipaddress.ip_network("169.254.0.0/16"),  # link-local, cloud metadata
    ipaddress.ip_network("fd00:ec2::/32"),
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba metadata
]


class ScopeError(Exception):
    pass


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    authorisation_id: int | None = None
    local: bool = False


def new_token() -> str:
    return secrets.token_hex(16)


def host_of(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScopeError("target must be an http(s) URL with a host name")
    return parsed.hostname.lower().rstrip(".")


def _resolve(host: str) -> list[ipaddress._BaseAddress]:
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ScopeError(f"cannot resolve {host}: {exc}") from exc
    return list({ipaddress.ip_address(i[4][0]) for i in infos})


def _is_local(addr: ipaddress._BaseAddress) -> bool:
    return addr.is_loopback or addr.is_private


def host_matches(pattern: str, host: str) -> bool:
    pattern = pattern.lower().strip().rstrip(".")
    if pattern.startswith("*."):
        return host == pattern[2:] or fnmatch.fnmatch(host, pattern)
    return host == pattern


def _reverse_names(host: str) -> list[str]:
    """Canonical name for a host name, PTR name for an IP address."""
    names: list[str] = []
    try:
        ipaddress.ip_address(host)
        try:
            names.append(socket.gethostbyaddr(host)[0])
        except OSError:
            pass
    except ValueError:
        try:
            for info in socket.getaddrinfo(host, None, flags=socket.AI_CANONNAME):
                if info[3]:
                    names.append(info[3])
        except OSError:
            pass
    return names


def blocked_reason(host: str, reverse=_reverse_names) -> str | None:
    """Permanent block check. Covers the name itself, its CNAME and, for IP
    targets, the PTR name."""
    rule = blocked_rule(host)
    if rule:
        return f"{host} is on the permanent block list ({rule})"
    for name in reverse(host):
        rule = blocked_rule(name)
        if rule:
            return f"{host} maps to {name}, which is on the permanent block list ({rule})"
    return None


def check_active_target(url: str, authorisations: list, *, allow_local: bool, today: date | None = None,
                        resolve=_resolve, reverse=_reverse_names) -> ScopeDecision:
    """Return whether an active scan of ``url`` is in scope.

    ``authorisations`` are the project's Authorisation rows.
    ``allow_local`` is True for self-hosted installs scanning the operator's own
    machine; it must be False on a hosted deployment to prevent SSRF into the
    platform's own network.
    """
    today = today or date.today()
    host = host_of(url)

    # 1. Permanent block list: government, military, notified CII, PSUs.
    #    No authorisation of any kind overrides this.
    reason = blocked_reason(host, reverse=reverse)
    if reason:
        return ScopeDecision(False, reason)

    addrs = [ipaddress.ip_address("127.0.0.1")] if host in LOCAL_NAMES else resolve(host)

    for a in addrs:
        if any(a in net for net in METADATA_NETS):
            return ScopeDecision(False, f"{host} resolves to a link-local or cloud metadata address")

    if host in LOCAL_NAMES or all(_is_local(a) for a in addrs):
        if allow_local:
            return ScopeDecision(True, "local or private target on this installation", local=True)
        return ScopeDecision(False, "local and private addresses are disabled on this installation")

    if any(_is_local(a) for a in addrs) and not allow_local:
        return ScopeDecision(False, f"{host} resolves to a mix of public and private addresses")

    for auth in authorisations:
        if not auth.verified or not (auth.valid_from <= today <= auth.valid_until):
            continue
        if not host_matches(auth.host_pattern, host):
            continue
        return ScopeDecision(True, f"authorised by #{auth.id} ({auth.method}) until {auth.valid_until}",
                             authorisation_id=auth.id)

    return ScopeDecision(False, f"no valid authorisation covers {host}; verify ownership or upload a letter")


def verify_http_file(host: str, token: str, client: httpx.Client | None = None) -> bool:
    """Ownership proof: https://<host>/.well-known/vapt-verify.txt contains the token."""
    client = client or httpx.Client(timeout=10, follow_redirects=False)
    for scheme in ("https", "http"):
        try:
            r = client.get(f"{scheme}://{host}/.well-known/vapt-verify.txt")
        except httpx.HTTPError:
            continue
        if r.status_code == 200 and token in r.text:
            return True
    return False


def verify_dns_txt(host: str, token: str) -> bool:
    """Ownership proof: TXT record ``vapt-verify=<token>`` on _vapt-verify.<host>."""
    import dns.resolver

    for name in (f"_vapt-verify.{host}", host):
        try:
            answers = dns.resolver.resolve(name, "TXT", lifetime=10)
        except Exception:
            continue
        for rdata in answers:
            txt = b"".join(rdata.strings).decode(errors="ignore")
            if txt.strip() == f"vapt-verify={token}":
                return True
    return False
