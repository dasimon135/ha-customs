"""Checks on manifest.json (requirements, metadata)."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding, Severity

REQUIRED_KEYS = ("domain", "name", "version")


def _is_pinned(req: str) -> bool:
    return "==" in req


def _has_constraint(req: str) -> bool:
    """True when the requirement carries any version operator (a floor like `foo>=1.2` counts)."""
    return any(op in req for op in ("==", ">=", "<=", "~=", ">", "<", "!="))


def _is_vcs_or_url(req: str) -> bool:
    r = req.lower()
    return r.startswith(("git+", "http://", "https://")) or "@ git+" in r or "@ http" in r


def requirement_list(manifest: dict) -> list[str] | None:
    """The requirements as a list of strings, or None when the manifest declares them in another shape.

    The manifest is audited data: a shape the rules do not expect must be reported, never crash the audit.
    """
    reqs = manifest.get("requirements", [])
    if isinstance(reqs, list) and all(isinstance(r, str) for r in reqs):
        return reqs
    return None


def check(integration_dir: Path) -> list[Finding]:
    path = integration_dir / "manifest.json"
    rel = str(path)
    if not path.is_file():
        return [Finding("MAN001", Severity.HIGH, "manifest.json is missing", rel)]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [Finding("MAN002", Severity.HIGH, f"manifest.json is unreadable: {exc}", rel)]
    if not isinstance(data, dict):
        return [Finding("MAN002", Severity.HIGH, "manifest.json is unreadable: not a JSON object", rel)]

    out: list[Finding] = []
    for key in REQUIRED_KEYS:
        if key not in data:
            out.append(Finding("MAN003", Severity.MEDIUM, f"manifest key '{key}' is missing", rel))

    requirements = requirement_list(data)
    if requirements is None:
        out.append(Finding("MAN002", Severity.HIGH,
                           "manifest.json is unreadable: requirements is not a list of strings", rel))
    for req in requirements or []:
        if _is_vcs_or_url(req):
            out.append(Finding("MAN010", Severity.HIGH,
                               f"requirement installed from a URL/VCS, not PyPI: {req}", rel))
        elif not _has_constraint(req):
            out.append(Finding("MAN011", Severity.LOW,
                               f"requirement has no version constraint at all: {req}", rel))
        elif not _is_pinned(req):
            # Calibration: a floor (`>=`) is the dominant convention among custom integrations,
            # popular ones included. Kept as evidence, not scored.
            out.append(Finding("MAN012", Severity.INFO,
                               f"requirement is a range, not an exact pin: {req}", rel))

    if not data.get("codeowners"):
        out.append(Finding("MAN020", Severity.LOW, "no codeowners declared", rel))
    if not data.get("documentation"):
        out.append(Finding("MAN021", Severity.LOW, "no documentation URL", rel))
    if "iot_class" not in data:
        out.append(Finding("MAN022", Severity.LOW, "iot_class missing (local vs cloud unknown)", rel))
    return out
