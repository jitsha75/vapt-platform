"""Normalised finding produced by every parser, plus shared helpers."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# OWASP Top 10 (2025) by CWE, for the most common weaknesses we see.
OWASP_2025 = {
    "A01": "A01:2025 Broken Access Control",
    "A02": "A02:2025 Security Misconfiguration",
    "A03": "A03:2025 Software Supply Chain Failures",
    "A04": "A04:2025 Cryptographic Failures",
    "A05": "A05:2025 Injection",
    "A06": "A06:2025 Insecure Design",
    "A07": "A07:2025 Authentication Failures",
    "A08": "A08:2025 Software or Data Integrity Failures",
    "A09": "A09:2025 Security Logging and Alerting Failures",
    "A10": "A10:2025 Mishandling of Exceptional Conditions",
}
CWE_TO_OWASP = {
    **{c: "A01" for c in (22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441,
                          497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 918, 922, 1275)},
    **{c: "A02" for c in (2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 693, 756, 776, 942,
                          1004, 1021, 1032, 1174)},
    **{c: "A03" for c in (937, 1035, 1104, 1395)},
    **{c: "A04" for c in (261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336,
                          337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916)},
    **{c: "A05" for c in (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113,
                          116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917, 1336)},
    **{c: "A06" for c in (73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434,
                          444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799,
                          807, 840, 841, 927, 1021, 1173)},
    **{c: "A07" for c in (255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613,
                          620, 640, 798, 940, 1216)},
    **{c: "A08" for c in (345, 353, 426, 494, 502, 565, 784, 829, 830, 915)},
    **{c: "A09" for c in (117, 223, 532, 778)},
    **{c: "A10" for c in (248, 252, 390, 391, 394, 396, 397, 460, 476, 755)},
}
CATEGORY_DEFAULT_OWASP = {"sca": "A03", "image": "A03", "iac": "A02", "posture": "A02", "secret": "A07"}


@dataclass
class RawFinding:
    category: str  # sast | secret | sca | iac | image | posture | dast
    tool: str
    rule_id: str
    title: str
    severity: str
    description: str = ""
    remediation: str = ""
    cvss: float | None = None
    cve: str = ""
    cwe: str = ""
    location: str = ""
    line: int | None = None
    snippet: str = ""
    evidence: str = ""
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    references: list[str] = field(default_factory=list)
    confirmed: bool = False
    owasp: str = ""

    def __post_init__(self) -> None:
        self.severity = norm_severity(self.severity)
        self.cwe = norm_cwe(self.cwe)
        if not self.owasp:
            self.owasp = owasp_for(self.cwe, self.category)
        if self.category in ("sca", "image"):
            # Vulnerable dependencies belong to supply chain whatever the CWE.
            self.owasp = OWASP_2025["A03"]
        self.title = (self.title or self.rule_id or "Finding")[:500]

    def fingerprint(self) -> str:
        """Stable identity used for deduplication across tools and scans.

        Findings from different tools about the same weakness at the same
        place share a fingerprint, so they merge into one finding.
        """
        if self.cve and self.package:
            key = f"vuln|{self.cve}|{self.package}|{self.installed_version}"
        elif self.category == "secret":
            key = f"secret|{self.location}"
        elif self.category == "sast":
            key = f"sast|{self.cwe or self.rule_id}|{self.location}"
        elif self.category == "dast":
            key = f"dast|{self.rule_id}|{self.location}"
        else:
            key = f"{self.category}|{self.rule_id}|{self.location}"
        return hashlib.sha256(key.encode()).hexdigest()

    def as_dict(self) -> dict:
        return asdict(self)


def _h(text: str) -> str:
    return hashlib.sha1(re.sub(r"\s+", " ", text).strip().encode()).hexdigest()[:16]


def norm_severity(value) -> str:
    v = str(value or "").strip().lower()
    return {
        "critical": "critical", "fatal": "critical",
        "high": "high", "error": "high",
        "medium": "medium", "moderate": "medium", "warning": "medium", "warn": "medium",
        "low": "low", "style": "info",
        "info": "info", "informational": "info", "note": "info", "unknown": "info", "negligible": "info",
    }.get(v, "medium")


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def norm_cwe(value) -> str:
    if not value:
        return ""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    m = re.search(r"(\d+)", str(value))
    return f"CWE-{m.group(1)}" if m else ""


def owasp_for(cwe: str, category: str) -> str:
    code = None
    if cwe:
        code = CWE_TO_OWASP.get(int(cwe.split("-")[1]))
    code = code or CATEGORY_DEFAULT_OWASP.get(category)
    return OWASP_2025.get(code, "") if code else ""


def redact(secret: str) -> str:
    """Never store a full secret: keep a few characters for recognition."""
    s = secret or ""
    if len(s) <= 8:
        return "*" * len(s)
    return s[:4] + "*" * min(len(s) - 6, 24) + s[-2:]
