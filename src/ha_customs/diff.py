"""What changed in the risk profile between two versions of a repository.

Compromises arrive with updates, so only differences are reported: new risky code (a changed argument
counts as new, a moved line or file does not), new or loosened dependencies, new hosts, new binaries.
The score counts what is new. It says nothing about the risk that was already there.
"""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import health, llm, release
from .capabilities import capabilities
from .compare import WEB_SUFFIXES, is_binary, relative, subtract
from .gittree import GitError, Tree, clone, materialize
from .health import REPO_RE
from .installed import compare, fingerprints
from .models import Finding, Report, Severity, ordered
from .rules import deps
from .rules.manifest import requirement_list
from .scanner import find_integrations, scan

REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


@dataclass
class DiffReport(Report):
    ref_a: str = ""
    ref_b: str = ""
    sha_a: str = ""
    sha_b: str = ""
    score_before: int = 0
    score_after: int = 0
    resolved: list[Finding] = field(default_factory=list)
    changed_files: dict[str, list[str]] = field(default_factory=dict)
    new_hosts: list[str] = field(default_factory=list)
    release_audited: bool = False  # the new release archive was compared with its tag
    capabilities_before: list[str] = field(default_factory=list)  # of the whole old version
    capabilities_after: list[str] = field(default_factory=list)  # of the whole new version, its zip included
    # Of the files the new version installs, by domain: `installed.compare` checks an installed folder against
    # them. Not in the JSON report. Empty when what gets installed was not read.
    fingerprints: dict[str, dict[str, str]] = field(default_factory=dict)
    kind: str = "diff"

    @property
    def capabilities(self) -> list[str]:
        return self.capabilities_after

    @property
    def release_zip(self) -> bool | None:
        if self.release_audited:
            return True
        # DIFF033: installs from an archive no one compared; ZIP000: the comparison failed.
        return False if any(f.rule_id in ("DIFF033", "ZIP000") for f in self.findings) else None

    @property
    def capabilities_added(self) -> list[str]:
        """What the new version can do that the old one could not: the change worth reading first."""
        return sorted(set(self.capabilities_after) - set(self.capabilities_before))

    def to_dict(self) -> dict:
        return self.header() | {
            "target": self.target,
            # ref and sha are null for a first release: there is nothing to come from.
            "from": {"ref": self.ref_a or None, "sha": self.sha_a or None, "score": self.score_before},
            "to": {"ref": self.ref_b, "sha": self.sha_b, "score": self.score_after},
            "score": self.score,
            "level": self.level,
            "new_hosts": self.new_hosts,
            "release_audited": self.release_audited,
            "capabilities": self.capabilities,
            "capabilities_added": self.capabilities_added,
            "coverage": self.coverage,
            "llm": self.llm.to_dict() if self.llm else None,
            "changed_files": self.changed_files,
            "findings": [f.to_dict() for f in ordered(self.findings)],
            "resolved": [f.to_dict() for f in ordered(self.resolved)],
        }


def _manifest(integration: Path) -> dict | None:
    try:
        data = json.loads((integration / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _requirements(manifest: dict) -> dict[str, str]:
    out = {}
    for req in requirement_list(manifest) or []:  # another shape is MAN002, not a list of letters
        m = REQ_NAME.match(req)
        is_bare_url = req.lstrip().lower().startswith(("git+", "http://", "https://"))
        key = req if is_bare_url or not m else re.sub(r"[-_.]+", "-", m.group(1)).lower()
        out[key] = req.strip()
    return out


def _manifest_changes(old: Path | None, new: Path, rel: str, pypi_fetch: deps.PyPIFetcher | None) -> list[Finding]:
    after = _manifest(new)
    before = _manifest(old) if old else {}
    if after is None or before is None:
        return []  # unreadable manifests are reported by MAN002 itself
    out = []
    a, b = _requirements(before), _requirements(after)
    for name, req in b.items():
        if name not in a:
            out.append(Finding("DIFF001", Severity.MEDIUM, f"new dependency: {req}", rel))
        elif a[name] != req:
            if "==" in a[name] and "==" not in req:
                out.append(Finding("DIFF003", Severity.LOW, f"dependency pin loosened: {a[name]} -> {req}", rel))
            else:
                out.append(Finding("DIFF002", Severity.INFO, f"dependency changed: {a[name]} -> {req}", rel))
    if pypi_fetch:
        # A requirement given by URL does not come from PyPI (MAN010 reports it).
        out += deps.check_new([name for name, req in b.items() if name not in a and "://" not in req], rel, pypi_fetch)
    out.extend(Finding("DIFF004", Severity.INFO, f"dependency removed: {req}", rel)
               for name, req in a.items() if name not in b)
    if old and before.get("codeowners") != after.get("codeowners"):
        out.append(Finding("DIFF020", Severity.LOW,
                           f"codeowners changed: {before.get('codeowners')} -> {after.get('codeowners')}", rel))
    return out


def _file_changes(a: Tree, b: Tree, prefixes: list[str]) -> tuple[dict[str, list[str]], list[Finding]]:
    def inside(path: str) -> bool:
        return any(path.startswith(p) for p in prefixes)

    changed = {
        "added": sorted(p for p in b.files if p not in a.files and inside(p)),
        "modified": sorted(p for p in b.files if p in a.files and a.files[p] != b.files[p] and inside(p)),
        "removed": sorted(p for p in a.files if p not in b.files and inside(p)),
    }
    touched = changed["added"] + changed["modified"]
    # Also a file that did not change but became unauditable (a new path now collides with it).
    out = [Finding("DIFF050", Severity.MEDIUM, why, p) for p, why in sorted(b.skipped.items())
           if inside(p) and (p in touched or p not in a.skipped)]
    out += [Finding("DIFF030", Severity.MEDIUM, "binary, script or archive added or changed: not analysed", p)
            for p in touched if p not in b.skipped and is_binary(b.root / p, p)]
    web = [p for p in touched if p.lower().endswith(WEB_SUFFIXES)]
    if web:
        out.append(Finding("DIFF031", Severity.INFO,
                           f"{len(web)} JavaScript/HTML file(s) added or changed: not analysed, "
                           "although they run in the browser with your Home Assistant session", web[0]))
    workflows = [p for p in sorted(b.files) if p.startswith(".github/workflows/") and a.files.get(p) != b.files[p]]
    if workflows:
        names = ", ".join(p.removeprefix(".github/workflows/") for p in workflows)
        out.append(Finding("DIFF032", Severity.INFO, f"{len(workflows)} CI workflow file(s) added or changed: {names}",
                           workflows[0]))
    try:
        hacs = json.loads((b.root / "hacs.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        hacs = {}
    if isinstance(hacs, dict) and hacs.get("zip_release"):
        out.append(Finding("DIFF033", Severity.INFO,
                           "installs come from a release archive (zip_release): this diff audits the git tree, "
                           "not that archive", "hacs.json"))
    return changed, out


def _prefix(integration: Path, root: Path) -> str:
    rel = integration.relative_to(root).as_posix()
    return "" if rel == "." else rel + "/"


def diff_trees(a: Tree, b: Tree, online: bool = False, osv_fetch: deps.Fetcher | None = None,
               pypi_fetch: deps.PyPIFetcher | None = None) -> DiffReport:
    ra = scan(a.root, online=online, osv_fetch=osv_fetch)
    rb = scan(b.root, online=online, osv_fetch=osv_fetch)
    before, after = relative(ra.findings, a.root), relative(rb.findings, b.root)

    old = {_prefix(p, a.root): p for p in find_integrations(a.root)}
    new = {_prefix(p, b.root): p for p in find_integrations(b.root)}
    changed, extra = _file_changes(a, b, sorted(set(old) | set(new)))

    added, resolved = subtract([f for f in before if f.rule_id != "NET010"],
                                [f for f in after if f.rule_id != "NET010"])
    # A lookup that failed on both sides is not "unchanged": the dependencies were not checked.
    added += [f for f in after if f.rule_id == "DEP000" and f not in added]
    # A compiled module that appears is CODE070; DIFF030 is left for one that changed.
    compiled = {f.file for f in added if f.rule_id == "CODE070"}
    extra = [f for f in extra if not (f.rule_id == "DIFF030" and f.file in compiled)]

    for prefix, integration in new.items():
        if prefix not in old:
            extra.append(Finding("DIFF040", Severity.MEDIUM, "new integration directory", prefix or "."))
        extra += _manifest_changes(old.get(prefix), integration, prefix + "manifest.json", pypi_fetch)

    new_hosts = sorted(set(rb.hosts) - set(ra.hosts))
    for host in new_hosts:
        first = next(f for f in after if f.rule_id == "NET010" and f.message == f"contacts host {host}")
        extra.append(Finding("DIFF010", Severity.LOW, f"new host named in the code: {host}", first.file, first.line))

    # Unchanged risky calls in a modified file: the call looks the same, what feeds it may not.
    fresh = {(f.file, f.line, f.rule_id) for f in added}
    for path in changed["modified"]:
        kept = [f for f in after if f.file == path and path.endswith(".py") and f.severity >= Severity.MEDIUM
                and (f.file, f.line, f.rule_id) not in fresh]
        if kept:
            sev = Severity.LOW if max(f.severity for f in kept) >= Severity.HIGH else Severity.INFO
            rules = ", ".join(sorted({f.rule_id for f in kept}))
            extra.append(Finding("DIFF060", sev, f"file with existing risky code was modified, review it ({rules})", path))

    touched = changed["added"] + changed["modified"]
    counted = {"python": sum(p.endswith(".py") for p in touched),
               "javascript": sum(p.lower().endswith(WEB_SUFFIXES) for p in touched),
               "binaries": sum(f.rule_id == "DIFF030" for f in extra), "online": online}
    return DiffReport(
        target="", findings=added + extra, counted=counted, sha_a=a.sha, sha_b=b.sha, score_before=ra.score, score_after=rb.score,
        resolved=resolved, changed_files=changed, new_hosts=new_hosts,
        capabilities_before=capabilities(ra.findings), capabilities_after=capabilities(rb.findings),
    )


# Rules that only mean something relative to an older version.
CHANGE_ONLY = {"DIFF001", "DIFF002", "DIFF003", "DIFF004", "DIFF010", "DIFF020", "DIFF040", "DIFF060"}


def _nothing(dest: Path) -> Tree:
    """The empty side of a first release."""
    dest.mkdir(parents=True, exist_ok=True)
    return Tree("", dest)


def _release_findings(a: Tree, b: Tree, repo: str, ref_a: str | None, ref_b: str, work: Path,
                      fetch: health.Fetcher | None, fetch_asset: release.Downloader | None,
                      old: list[Finding] | None = None,
                      ) -> tuple[list[Finding], list[Finding], list[Finding]] | None:
    """What the new release archive adds beyond its tag, minus what the old one already did; then all the
    findings of each archive. None when the new version does not install from an archive. `old`: the
    findings of the old archive, when it was already read."""
    if not release.hacs_settings(b).get("zip_release"):
        return None
    new = release.audit(b, repo, ref_b, work / "release-b", fetch, fetch_asset)
    if old is None:
        old = release.audit(a, repo, ref_a, work / "release-a", fetch, fetch_asset) if ref_a else []
    added, _ = subtract(old, new)
    # "Not audited" is never old news.
    return added + [f for f in new if f.rule_id == "ZIP000" and f not in added], new, old


def _fingerprints(root: Path) -> dict[str, dict[str, str]]:
    """By domain, the name of the folder HACS installs into."""
    out = {}
    for integration in find_integrations(root):
        domain = (_manifest(integration) or {}).get("domain")
        if isinstance(domain, str):
            out[domain] = fingerprints(integration)
    return out


def _not_installed(expected: dict[str, dict[str, str]], installed: dict[str, Path]) -> list[str]:
    """What runs in the installed folders that the version they are said to hold does not account for."""
    out: list[str] = []
    for domain, folder in sorted(installed.items()):
        if domain not in expected:
            out.append(f"{domain}/")
            continue
        drift = compare(expected[domain], folder)
        out += [f"{domain}/{name}" for name in (*drift.modified, *drift.unexpected)]
    return out


def diff(
    target: str,
    ref_a: str | None,
    ref_b: str,
    online: bool = False,
    osv_fetch: deps.Fetcher | None = None,
    audit_release: bool = True,
    github_repo: str | None = None,
    github_fetch: health.Fetcher | None = None,
    fetch_asset: release.Downloader | None = None,
    reviewer: llm.Reviewer | None = None,
    pypi_fetch: deps.PyPIFetcher | None = None,
    installed: dict[str, Path] | None = None,
) -> DiffReport:
    """`target` is a local git repository, or OWNER/REPO on GitHub (cloned bare into a temp directory).

    For a GitHub repository (or when `github_repo` names it) that installs from a release archive, the
    archives of both refs are compared with their tags. `ref_a` None is a first release: everything is new.

    `online` asks OSV and PyPI; `pypi_fetch` alone asks PyPI only, about the packages the new version adds.

    `installed` maps a domain to the folder that runs here. `ref_a` is read from the repository today, and a
    tag can be moved, an asset replaced: when a folder is not what `ref_a` installs now, nothing vouches for
    the starting point, and the whole of `ref_b` is scored as for a first release (DIFF070).
    Raises OSError when the archive `ref_a` installs could not be fetched: the comparison is unknown.
    """
    with tempfile.TemporaryDirectory(prefix="ha-customs-", ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        if Path(target).is_dir():
            repo = Path(target)
        elif REPO_RE.match(target):
            repo = clone(target, work / "clone.git", [ref for ref in (ref_a, ref_b) if ref])
            github_repo = github_repo or target
        else:
            raise GitError(f"not a directory nor OWNER/REPO: {target!r}")
        # Both sides use the same directory name so that a repo-root integration keeps one identity.
        a = materialize(repo, ref_a, work / "a" / "repo") if ref_a else _nothing(work / "a" / "repo")
        b = materialize(repo, ref_b, work / "b" / "repo")
        base, old_zip, moved = ref_a, None, []
        if installed and ref_a:
            if audit_release and github_repo and release.hacs_settings(a).get("zip_release"):
                old_zip = release.audit(a, github_repo, ref_a, work / "release-a", github_fetch, fetch_asset)
                # INFO is a lookup that failed (outage, rate limit): it says nothing about the folder, and scoring
                # everything would be a false alarm. An archive that is missing or bad still vouches for nothing.
                if failed := next((f for f in old_zip if f.rule_id == "ZIP000" and f.severity == Severity.INFO), None):
                    raise OSError(f"cannot compare the installed folder with {ref_a}: {failed.message}")
                unread = any(f.rule_id == "ZIP000" for f in old_zip)
                expected = {} if unread else _fingerprints(work / "release-a" / "zip")
            else:
                expected = _fingerprints(a.root)
            moved = _not_installed(expected, installed)
            if moved:
                base, old_zip, a = None, None, _nothing(work / "nothing" / "repo")
        if online and pypi_fetch is None:
            pypi_fetch = health.github_fetcher(None)
        report = diff_trees(a, b, online=online, osv_fetch=osv_fetch, pypi_fetch=pypi_fetch if base else None)
        if not base:
            # Against nothing, every dependency, host and directory is "new": that is a scan, not news.
            report.findings = [f for f in report.findings if f.rule_id not in CHANGE_ONLY]
        if not release.hacs_settings(b).get("zip_release"):
            report.fingerprints = _fingerprints(b.root)
        if audit_release and github_repo:
            zips = _release_findings(a, b, github_repo, base, ref_b, work, github_fetch, fetch_asset, old_zip)
            if zips is not None:
                found, in_new_zip, in_old_zip = zips
                # What runs is the archive: what only it can do counts for its version.
                report.capabilities_after = sorted({*report.capabilities_after, *capabilities(in_new_zip)})
                report.capabilities_before = sorted({*report.capabilities_before, *capabilities(in_old_zip)})
                # ZIP000 on the new side means its archive was not read: keep saying so.
                if not any(f.rule_id == "ZIP000" for f in found):
                    # The warning that the archive is not audited no longer applies.
                    report.findings = [f for f in report.findings if f.rule_id != "DIFF033"]
                    report.release_audited = True
                    report.fingerprints = _fingerprints(work / "release-b" / "zip")
                report.findings += found
        if moved:
            names = ", ".join(moved[:3]) + (f", +{len(moved) - 3}" if len(moved) > 3 else "")
            report.findings.append(Finding(
                "DIFF070", Severity.INFO,
                f"the installed folder is not {ref_a} as it is published today ({names}): "
                f"the whole of {ref_b} is scored, not only what changed"))
        if reviewer:
            docs, left_out = llm.diff_documents(a, b, report.changed_files, report.findings, work / "release-b" / "zip")
            reviewer.review(report, docs, left_out)
    report.target, report.ref_a, report.ref_b = target, ref_a or "", ref_b
    return report
