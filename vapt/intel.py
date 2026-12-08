"""Threat intelligence: CISA KEV and FIRST EPSS, cached in the database."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from vapt.config import get_settings
from vapt.models import IntelEntry

log = logging.getLogger(__name__)
TTL = timedelta(hours=24)
_kev_cache: tuple[datetime, set[str]] | None = None


def _kev_set(client: httpx.Client) -> set[str]:
    global _kev_cache
    now = datetime.now(timezone.utc)
    if _kev_cache and now - _kev_cache[0] < TTL:
        return _kev_cache[1]
    r = client.get(get_settings().kev_url, timeout=60)
    r.raise_for_status()
    cves = {v["cveID"].upper() for v in r.json().get("vulnerabilities", [])}
    _kev_cache = (now, cves)
    return cves


def _epss(client: httpx.Client, cves: list[str]) -> dict[str, float]:
    scores: dict[str, float] = {}
    for i in range(0, len(cves), 100):
        batch = cves[i:i + 100]
        r = client.get(get_settings().epss_url, params={"cve": ",".join(batch)}, timeout=60)
        r.raise_for_status()
        for row in r.json().get("data", []):
            scores[row["cve"].upper()] = float(row["epss"])
    return scores


def enrich(session: Session, cves: set[str]) -> dict[str, IntelEntry]:
    """Return intel for the given CVEs, refreshing stale entries. Failures are
    logged and leave the cache as it is: scoring then falls back to severity."""
    cves = {c.upper() for c in cves if c and c.upper().startswith("CVE-")}
    if not cves:
        return {}
    existing = {e.cve: e for e in session.scalars(select(IntelEntry).where(IntelEntry.cve.in_(cves)))}
    now = datetime.now(timezone.utc)

    def stale(e: IntelEntry) -> bool:
        ts = e.updated_at if e.updated_at.tzinfo else e.updated_at.replace(tzinfo=timezone.utc)
        return now - ts > TTL

    todo = sorted(c for c in cves if c not in existing or stale(existing[c]))
    if todo and get_settings().intel_enabled:
        try:
            with httpx.Client(follow_redirects=True) as client:
                kev = _kev_set(client)
                epss = _epss(client, todo)
            for c in todo:
                e = existing.get(c) or IntelEntry(cve=c)
                e.kev = c in kev
                e.epss = epss.get(c)
                e.updated_at = now
                session.add(e)
                existing[c] = e
        except Exception as exc:  # network down, feed format change
            log.warning("threat intel refresh failed: %s", exc)
    return existing
