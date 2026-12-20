"""Known-vulnerability lookup of pinned requirements through OSV (https://osv.dev). Opt-in: `--online`.

Only package names and exact versions leave the machine, in one batch request. Requirements without
an exact `==` pin have no single version to look up and are skipped (MAN011/MAN012 already cover them).
The batch endpoint returns advisory ids but no severity, so every hit is reported at one fixed level.
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Callable
from pathlib import Path

from ..models import Finding, Severity
from .manifest import requirement_list

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
PINNED = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;,]+)")
MAX_IDS_SHOWN = 5

# A fetcher takes the OSV batch payload and returns the decoded JSON response.
Fetcher = Callable[[dict], dict]


def osv_fetch(payload: dict) -> dict:
    req = urllib.request.Request(
        OSV_BATCH_URL,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "ha-customs"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)


def pinned_requirements(integration_dir: Path) -> list[tuple[str, str]]:
    try:
        data = json.loads((integration_dir / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []  # MAN002 reports it
    out = []
    for req in requirement_list(data) or []:
        m = PINNED.match(req)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def check(integration_dir: Path, fetch: Fetcher = osv_fetch) -> list[Finding]:
    rel = str(integration_dir / "manifest.json")
    reqs = pinned_requirements(integration_dir)
    if not reqs:
        return []
    payload = {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in reqs]}
    try:
        results = fetch(payload).get("results", [])
    except (OSError, ValueError) as exc:
        # Never fail silently: a missing check must not read as "no vulnerabilities".
        return [Finding("DEP000", Severity.INFO, f"OSV lookup failed, dependencies not checked: {exc}", rel)]
    out: list[Finding] = []
    for (name, version), result in zip(reqs, results, strict=False):
        vulns = sorted(v["id"] for v in (result or {}).get("vulns", []) if "id" in v)
        if vulns:
            shown = ", ".join(vulns[:MAX_IDS_SHOWN]) + (f" (+{len(vulns) - MAX_IDS_SHOWN} more)"
                                                        if len(vulns) > MAX_IDS_SHOWN else "")
            out.append(Finding("DEP001", Severity.MEDIUM,
                               f"{name}=={version} has known vulnerabilities: {shown}", rel))
    return out
