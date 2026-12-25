"""What the network knows about requirements: known vulnerabilities (OSV) and packages new to PyPI.

`check` looks pinned requirements up on OSV (https://osv.dev). Opt-in: `--online`.

Only package names and exact versions leave the machine, in one batch request. Requirements without
an exact `==` pin have no single version to look up and are skipped (MAN011/MAN012 already cover them).
The batch endpoint returns advisory ids but no severity, so every hit is reported at one fixed level.

`check_new` asks PyPI when the packages an update adds were first published. Only their names are sent.
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path
from typing import Any

from ..models import Finding, Severity
from .manifest import requirement_list

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
PINNED = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;,]+)")
MAX_IDS_SHOWN = 5
PYPI_URL = "https://pypi.org/pypi/{}/json"
NEW_PACKAGE_DAYS = 30
MAX_PYPI_LOOKUPS = 20  # the list comes from the audited manifest

# A fetcher takes the OSV batch payload and returns the decoded JSON response.
Fetcher = Callable[[dict], dict]
# A PyPI fetcher takes a URL and returns the decoded JSON, or None for 404 (as health.Fetcher does).
PyPIFetcher = Callable[[str], Any]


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


def _first_published(data: Any) -> datetime | None:
    """When the first file of a package was uploaded; None when it has no file."""
    if data is None:
        return None
    try:
        return min((datetime.fromisoformat(file["upload_time_iso_8601"])
                    for files in data["releases"].values() for file in files), default=None)
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError(f"unexpected answer ({exc.__class__.__name__})") from exc


def check_new(names: Iterable[str], rel: str, fetch: PyPIFetcher) -> list[Finding]:
    """`names`: normalised names of the packages that the audited version adds.

    The age of the package, not of the version pinned: integrations often release their own library the
    same day, while a package that did not exist a month ago is rare (calibration: 1 update in 865)."""
    names = list(names)
    out: list[Finding] = []
    failed: list[str] = []
    for name in names[:MAX_PYPI_LOOKUPS]:
        try:
            first = _first_published(fetch(PYPI_URL.format(name)))
            age = None if first is None else (datetime.now(UTC) - first).total_seconds() / 86400
        except (OSError, HTTPException, ValueError, TypeError) as exc:
            failed.append(f"{name} ({exc})")
            continue
        if age is None:
            out.append(Finding("DIFF005", Severity.HIGH,
                               f"new dependency {name} is not on PyPI: anyone could publish under that name", rel))
        elif age < NEW_PACKAGE_DAYS:
            out.append(Finding("DIFF005", Severity.HIGH,
                               f"new dependency {name} is new to PyPI too: first published {int(age)} day(s) ago", rel))
    if len(names) > MAX_PYPI_LOOKUPS:
        failed.append(f"{len(names) - MAX_PYPI_LOOKUPS} more (over the limit of {MAX_PYPI_LOOKUPS})")
    if failed:
        # Never fail silently, as above.
        out.append(Finding("DEP000", Severity.INFO,
                           f"PyPI lookup failed, age of new dependencies not checked: {', '.join(failed)}", rel))
    return out
