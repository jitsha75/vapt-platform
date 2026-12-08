"""Priority scoring: severity adjusted by exploit intelligence and context.

Output is P1 (fix now) to P4 (backlog) with a one-line reason, which is what
developers and buyers act on, rather than a raw CVSS number.
"""

from __future__ import annotations

BASE = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 4}


def prioritise(*, severity: str, category: str, kev: bool = False, epss: float | None = None,
               confirmed: bool = False, internet_facing: bool = False, criticality: str = "medium",
               cve: str = "") -> tuple[str, str]:
    level = BASE.get(severity, 3)
    reasons = [f"{severity} severity"]

    if kev:
        level = 1
        reasons.append("listed in CISA Known Exploited Vulnerabilities")
    elif epss is not None and cve:
        if epss >= 0.5:
            level -= 1
            reasons.append(f"EPSS {epss:.0%} chance of exploitation in 30 days")
        elif epss >= 0.1 and level > 2:
            level -= 1
            reasons.append(f"EPSS {epss:.0%}")
        elif epss < 0.01 and level <= 2 and not confirmed and not internet_facing:
            level += 1
            reasons.append(f"EPSS below 1%, exploitation unlikely")

    if category == "secret":
        if level > 2:
            reasons.append("exposed credential")
        level = min(level, 2)

    if confirmed and severity in ("critical", "high", "medium"):
        level -= 1
        reasons.append("confirmed against the running app")

    if internet_facing and severity in ("critical", "high", "medium") and category in ("dast", "sca", "image",
                                                                                       "posture"):
        level -= 1
        reasons.append("internet-facing target")

    if criticality == "high" and severity in ("critical", "high", "medium"):
        level -= 1
        reasons.append("business-critical asset")
    elif criticality == "low" and not kev:
        level += 1
        reasons.append("low-criticality asset")

    level = max(1, min(4, level))
    return f"P{level}", "; ".join(reasons)
