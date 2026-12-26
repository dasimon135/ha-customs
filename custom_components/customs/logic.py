"""Everything the integration decides, without Home Assistant: tested on any platform."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from pathlib import Path
from urllib.parse import quote, unquote

from ha_customs.capabilities import DESCRIPTIONS
from ha_customs.coverage import gaps
from ha_customs.diff import diff
from ha_customs.health import github_fetcher
from ha_customs.installed import compare
from ha_customs.markdown import code, text
from ha_customs.models import Finding, Report, Severity
from ha_customs.scanner import find_integrations, scan

_LOGGER = logging.getLogger(__name__)

_NAME = r"[A-Za-z0-9_.-]+"
RELEASE_URL = re.compile(rf"^https://github\.com/({_NAME}/{_NAME})/releases/tag/([^/?#]+)$")
REPO_URL = re.compile(rf"^https://github\.com/({_NAME}/{_NAME}?)(?:\.git)?(?:[/?#].*)?$")


def release_target(url: object) -> tuple[str, str] | None:
    """(OWNER/REPO, tag) from the release_url of an update entity."""
    m = RELEASE_URL.match(url) if isinstance(url, str) else None
    return (m[1], unquote(m[2])) if m else None


def release_repo(url: object) -> str | None:
    """OWNER/REPO from any GitHub URL of an update entity, release tag or not."""
    m = REPO_URL.match(url.strip()) if isinstance(url, str) else None
    return m[1].removesuffix(".git") if m else None


def manifest_repo(manifest: dict) -> str | None:
    """OWNER/REPO, lower case, from the GitHub URL of a manifest's issue tracker or documentation."""
    for key in ("issue_tracker", "documentation"):
        url = manifest.get(key)
        if isinstance(url, str) and (m := REPO_URL.match(url.strip())):
            return m[1].removesuffix(".git").lower()
    return None


def matching_domains(repo: str, manifests: dict[str, dict]) -> list[str]:
    """Every installed folder whose manifest points to `repo`, sorted."""
    return sorted(d for d, m in manifests.items() if manifest_repo(m) == repo.lower())


def match_domain(repo: str, manifests: dict[str, dict]) -> str | None:
    """The one installed folder whose manifest points to `repo`; None when there are none or several."""
    hits = matching_domains(repo, manifests)
    return hits[0] if len(hits) == 1 else None


def raises_repair(score: int, threshold: int) -> bool:
    return score >= threshold


def issue_severity(level: str) -> str:
    return "error" if level == "high" else "warning"


def _where(finding: dict) -> str:
    """Several findings of one rule read the same: the place is what tells them apart."""
    if not finding.get("file"):
        return ""
    line = finding.get("line")
    return ", " + code(f"{finding['file']}:{line}" if line else finding["file"])


def compare_url(repo: str, from_version: str, to_version: str) -> str:
    """GitHub's page of every change between two versions: what a reader of the Repair can check next."""
    if not re.fullmatch(f"{_NAME}/{_NAME}", repo):
        raise ValueError(f"not OWNER/REPO: {repo!r}")
    return f"https://github.com/{repo}/compare/{quote(from_version, safe='')}...{quote(to_version, safe='')}"


def _capability(name: object) -> str:
    known = DESCRIPTIONS.get(name) if isinstance(name, str) else None
    return f"{code(name)} ({known})" if known else text(name, 40)


def _details(report: dict) -> str:
    """What the update can newly do, and what the audit did not read. Empty for a report without these fields
    (cached by an older library) and when there is nothing to say. Each part ends with a blank line."""
    out = ""
    if added := report.get("capabilities_added"):
        out += "New capabilities: " + ", ".join(_capability(c) for c in added[:9]) + ".\n\n"
    if found := gaps(report.get("coverage")):
        out += "Coverage: " + "; ".join(found) + ".\n\n"
    return out


def repair_placeholders(report: dict, name: str, from_version: str, to_version: str, repo: str) -> dict[str, str]:
    """Repairs render Markdown and every finding comes from the audited code: all of it goes through text()."""
    lines = [
        f"- {text(f['severity'])} {text(f['rule_id'])}: {text(f['message'])}{_where(f)}" for f in report["findings"][:3]
    ]
    return {
        "name": text(name, 80),
        "from_version": text(from_version, 80),
        "to_version": text(to_version, 80),
        "score": str(report["score"]),
        "findings": "\n".join(lines),
        "details": _details(report),
        "compare_url": compare_url(repo, from_version, to_version),
    }


def review_fingerprint(report: dict) -> str:
    """What a review vouches for: the findings that weigh on the score, and the capabilities.

    Line numbers are left out, since any edit above a finding moves it, and so are INFO findings, which
    weigh nothing: neither should bring a reviewed integration back. A new finding, or the same one in
    another file, does.
    """
    weighed = sorted(
        [str(f.get("rule_id")), str(f.get("severity")), str(f.get("file")), str(f.get("message"))]
        for f in report.get("findings") or [] if f.get("severity") != "INFO"
    )
    content = {"findings": weighed, "capabilities": sorted(str(c) for c in report.get("capabilities") or [])}
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


def review_state(report: dict, threshold: int, reviewed: str | None) -> str:
    """reviewed: what was vouched for is what is installed; changed: it was reviewed, and moved since."""
    if reviewed is not None and reviewed == review_fingerprint(report):
        return "reviewed"
    if not raises_repair(report["score"], threshold):
        return "not_needed"
    return "changed" if reviewed is not None else "pending"


def is_linked_copy(folder: Path, real_root: Path) -> bool:
    """A link to a folder inside custom_components/: its code is already scored where it lives.

    Spook links its sub integrations from spook/integrations/ into custom_components/. Scoring them
    again would add devices, and their manifests, which name the same repository, would make the
    update of Spook ambiguous. A link to code outside custom_components/ is the only copy: kept.
    """
    return folder.is_symlink() and folder.resolve().is_relative_to(real_root)


def read_manifests(root: Path) -> dict[str, dict]:
    """The manifest of every integration folder under custom_components/, by domain. Reads nothing else."""
    manifests: dict[str, dict] = {}
    if not root.is_dir():
        return manifests
    real_root = root.resolve()
    for folder in find_integrations(root):
        if is_linked_copy(folder, real_root):
            continue
        try:
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(manifest, dict):
            manifests[folder.name] = manifest
    return manifests


def scan_installed(root: Path) -> tuple[dict[str, dict], dict[str, dict]]:
    """(reports, manifests) by domain for every integration folder under custom_components/."""
    reports: dict[str, dict] = {}
    manifests = read_manifests(root)
    for domain in manifests:
        folder = root / domain
        try:
            reports[domain] = scan(folder).to_dict()
        except Exception as exc:
            # One folder that defeats the scanner must not take the scores of all the others down.
            _LOGGER.exception("Cannot scan %s", domain)
            reports[domain] = failed_report(folder, exc)
    return reports, manifests


def failed_report(folder: Path, exc: Exception) -> dict:
    """A report that says the folder was not analysed: never a clean score."""
    why = f"the scan failed, nothing was analysed: {exc.__class__.__name__}: {exc}"[:300]
    report = Report(target=str(folder), root=str(folder), findings=[Finding("CODE099", Severity.MEDIUM, why)])
    return report.to_dict()


def audit_update(repo: str, installed: str, latest: str, token: str | None, folders: dict[str, Path]) -> dict:
    """What updating from `installed` to `latest` brings, and the `fingerprints` of what it installs, which are
    not part of the report. Blocking: run it in the executor.

    `folders`, by domain, are what runs here: when they are not `installed` as GitHub serves it today, the
    whole of `latest` is scored.

    PyPI is asked about the packages the update adds, without the GitHub token: Home Assistant would
    download them from there anyway."""
    report = diff(repo, installed, latest, github_fetch=github_fetcher(token), pypi_fetch=github_fetcher(None),
                  installed=folders)
    return report.to_dict() | {"fingerprints": report.fingerprints}


def check_install(audited: dict[str, str], folder: Path) -> dict:
    """An installed folder against the fingerprints its audit left. Blocking: run it in the executor."""
    drift = compare(audited, folder)
    return {"status": "as_audited" if drift.matches else "different", "modified": drift.modified,
            "unexpected": drift.unexpected, "missing": drift.missing}


def install_placeholders(result: dict, name: str) -> dict[str, str]:
    """File names come from the installed code: shown as code spans, like everything else in a Repair."""
    names = [*result["modified"], *result["unexpected"]]
    lines = [f"- {code(n)}" for n in names[:5]]
    if len(names) > 5:
        lines.append(f"- +{len(names) - 5}")
    return {"name": text(name, 80), "version": text(result["version"], 80), "files": "\n".join(lines)}
