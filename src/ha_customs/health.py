"""Project health signals from the GitHub API (opt-in: `scan --github OWNER/REPO`).

Health is not safety. A stale or one-person project is not malicious, and a lively one can be. These
signals describe how likely a problem is to go unnoticed or unfixed, and how fresh a takeover would be.

Network: api.github.com (the token, if any, is only ever sent there) and pypi.org for the current
Home Assistant version. Without GITHUB_TOKEN/GH_TOKEN the API allows 60 requests an hour; one repo uses 8.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from .models import Finding, Severity

API = "https://api.github.com"
HA_PYPI = "https://pypi.org/pypi/homeassistant/json"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

# Thresholds in days. Calibrated on the corpus (see calibration/): stale means "nobody is patching".
STALE_LOW = 365
STALE_MEDIUM = 730
YOUNG_MEDIUM = 30
YOUNG_LOW = 180

# A fetcher takes a full URL and returns decoded JSON, or None for 404/204 (absent). Failures raise OSError.
Fetcher = Callable[[str], Any]


def github_fetcher(token: str | None) -> Fetcher:
    """A fetcher that sends `token` to the GitHub API, and only to it."""

    def fetch(url: str) -> Any:
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "ha-customs"}
        if token and url.startswith(API + "/"):
            headers["Authorization"] = f"Bearer {token}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as resp:
                return None if resp.status == 204 else json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise OSError(f"HTTP {exc.code} for {url}") from exc

    return fetch


def github_fetch(url: str) -> Any:
    """The command line's fetcher: the token, if any, comes from GITHUB_TOKEN or GH_TOKEN."""
    return github_fetcher(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))(url)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", text)[:3])


def _days(then: str, now: datetime) -> int:
    return (now - _parse(then)).days


def collect(repo: str, fetch: Fetcher = github_fetch, now: datetime | None = None) -> tuple[list[Finding], dict]:
    """Return (findings, facts). Facts are raw evidence, kept in the report even when nothing is flagged."""
    if not REPO_RE.match(repo):
        raise ValueError(f"not an OWNER/REPO string: {repo!r}")
    now = now or datetime.now(UTC)
    owner = repo.split("/")[0]
    facts: dict[str, Any] = {"repo": repo}
    try:
        info = fetch(f"{API}/repos/{repo}")
        if info is None:
            return [Finding("HEALTH000", Severity.MEDIUM, f"repository {repo} not found on GitHub")], facts
        commits = fetch(f"{API}/repos/{repo}/commits?per_page=1") or []
        contributors = fetch(f"{API}/repos/{repo}/contributors?per_page=100")
        releases = fetch(f"{API}/repos/{repo}/releases?per_page=1") or []
        tags = fetch(f"{API}/repos/{repo}/tags?per_page=1") or []
        user = fetch(f"{API}/users/{owner}") or {}
        hacs = fetch(f"{API}/repos/{repo}/contents/hacs.json")
        ha_current = (fetch(HA_PYPI) or {}).get("info", {}).get("version")
    except (OSError, ValueError) as exc:
        # Never fail silently: a missing check must not read as "healthy".
        return [Finding("HEALTH000", Severity.INFO, f"GitHub lookup failed, health not checked: {exc}")], facts

    last_commit = commits[0]["commit"]["committer"]["date"] if commits else info.get("pushed_at")
    n_contrib = None if contributors is None else len(contributors)
    ha_min = None
    if hacs and hacs.get("content"):
        try:
            ha_min = json.loads(base64.b64decode(hacs["content"])).get("homeassistant")
        except ValueError:
            pass
    facts.update(
        archived=bool(info.get("archived")), fork=bool(info.get("fork")), stars=info.get("stargazers_count"),
        last_commit=last_commit, contributors=n_contrib, has_release=bool(releases), has_tag=bool(tags),
        owner_type=user.get("type"), owner_created=user.get("created_at"), ha_min=ha_min, ha_current=ha_current,
    )

    out: list[Finding] = []
    if facts["archived"]:
        out.append(Finding("HEALTH001", Severity.MEDIUM, "repository is archived: no further fixes are coming"))
    if last_commit:
        age = _days(last_commit, now)
        if age > STALE_MEDIUM:
            out.append(Finding("HEALTH002", Severity.MEDIUM, f"last commit {age} days ago ({last_commit[:10]})"))
        elif age > STALE_LOW:
            out.append(Finding("HEALTH002", Severity.LOW, f"last commit {age} days ago ({last_commit[:10]})"))
    if user.get("created_at"):
        age = _days(user["created_at"], now)
        if age < YOUNG_MEDIUM:
            out.append(Finding("HEALTH003", Severity.MEDIUM, f"owner account is {age} days old"))
        elif age < YOUNG_LOW:
            out.append(Finding("HEALTH003", Severity.LOW, f"owner account is {age} days old"))
    if not releases and not tags:
        out.append(Finding("HEALTH004", Severity.LOW, "no release and no tag: versions cannot be told apart"))
    if n_contrib == 1:
        out.append(Finding("HEALTH005", Severity.INFO, "a single contributor (bus factor 1)"))
    if facts["fork"]:
        out.append(Finding("HEALTH006", Severity.INFO, "repository is a fork"))
    if ha_min and ha_current and _version(str(ha_min)) > _version(ha_current):
        out.append(Finding("HEALTH007", Severity.MEDIUM,
                           f"requires Home Assistant {ha_min}, newer than the current release {ha_current}"))
    return out, facts
