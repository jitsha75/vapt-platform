"""Scan profiles: which tools run for which kind of target."""

from vapt.scanners import code, runtime  # noqa: F401  (register adapters)
from vapt.scanners.base import REGISTRY

PROFILES: dict[str, dict] = {
    "code-full": {
        "label": "Code: SAST, secrets, dependencies, IaC",
        "kinds": ["code"],
        "tools": code.CODE_TOOLS,
        "active": False,
    },
    "image": {
        "label": "Image: CVEs, secrets, best practice",
        "kinds": ["image"],
        "tools": runtime.IMAGE_TOOLS,
        "active": False,
    },
    "container": {
        "label": "Container: posture, image CVEs, best practice",
        "kinds": ["container"],
        "tools": runtime.CONTAINER_TOOLS,
        "active": False,
    },
    "dast-baseline": {
        "label": "Web app: ZAP passive baseline and Nuclei checks",
        "kinds": ["url", "container"],
        "tools": runtime.DAST_TOOLS,
        "active": True,  # sends traffic to the target: scope gate applies
    },
    "container-full": {
        "label": "Container: posture, image and web app checks",
        "kinds": ["container"],
        "tools": runtime.CONTAINER_TOOLS + runtime.DAST_TOOLS,
        "active": True,
    },
}


def profiles_for(kind: str) -> dict[str, dict]:
    return {k: v for k, v in PROFILES.items() if kind in v["kinds"]}


def queue_for(tool: str) -> str:
    return REGISTRY[tool][0]
