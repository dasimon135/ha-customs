from __future__ import annotations

from datetime import datetime
from pathlib import Path

from . import health
from .coverage import count_files
from .models import Report
from .rules import ALL_RULES, deps


def find_integrations(root: Path) -> list[Path]:
    """Accepts a repo root (with custom_components/), a custom_components dir, or one integration dir."""
    if (root / "manifest.json").is_file():
        return [root]
    cc = root / "custom_components" if (root / "custom_components").is_dir() else root
    return sorted(p for p in cc.iterdir() if p.is_dir() and not p.name.startswith((".", "__")))


def scan(
    path: str | Path,
    online: bool = False,
    osv_fetch: deps.Fetcher | None = None,
    github_repo: str | None = None,
    github_fetch: health.Fetcher | None = None,
    now: datetime | None = None,
) -> Report:
    root = Path(path)
    report = Report(target=str(root), root=str(root))
    integrations = find_integrations(root) if root.is_dir() else []
    report.counted = {"python": 0, "javascript": 0, "binaries": 0, "online": online}
    for integ in integrations:
        for kind, n in count_files(integ).items():
            report.counted[kind] += n
        for rule in ALL_RULES:
            report.findings.extend(rule(integ))
        if online:
            report.findings.extend(deps.check(integ, osv_fetch or deps.osv_fetch))
    if github_repo:
        found, report.health = health.collect(github_repo, github_fetch or health.github_fetch, now)
        report.findings.extend(found)
    return report
