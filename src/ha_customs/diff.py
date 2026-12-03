"""What changed in the risk profile between two versions of a repository.

Compromises arrive with updates, so only differences are reported: new risky code (a changed argument
counts as new, a moved line or file does not), new or loosened dependencies, new hosts, new binaries.
The score counts what is new. It says nothing about the risk that was already there.
"""

from __future__ import annotations

import json
import re
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path

from .gittree import GitError, Tree, git, materialize
from .health import REPO_RE
from .models import Finding, Report, Severity
from .rules import deps
from .scanner import find_integrations, scan

BINARY_SUFFIXES = (".so", ".pyd", ".dll", ".dylib", ".exe", ".pyc", ".bin", ".wasm", ".whl", ".zip", ".tar", ".gz",
                   ".sh")
WEB_SUFFIXES = (".js", ".mjs", ".html", ".js.gz")
MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe")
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

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "from": {"ref": self.ref_a, "sha": self.sha_a, "score": self.score_before},
            "to": {"ref": self.ref_b, "sha": self.sha_b, "score": self.score_after},
            "score": self.score,
            "level": self.level,
            "new_hosts": self.new_hosts,
            "changed_files": self.changed_files,
            "findings": [f.to_dict() for f in self.findings],
            "resolved": [f.to_dict() for f in self.resolved],
        }


def _relative(findings: list[Finding], root: Path) -> list[Finding]:
    out = []
    for f in findings:
        if f.file:
            f = replace(f, file=Path(f.file).relative_to(root).as_posix(),
                        message=f.message.replace(str(root), "."))
        out.append(f)
    return out


def _subtract(left: list[Finding], right: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """Multiset difference both ways, ignoring line numbers; code that merely moved file cancels out."""

    def unmatched(a: list[Finding], b: list[Finding], key) -> tuple[list[Finding], list[Finding]]:
        pool: dict[tuple, list[Finding]] = defaultdict(list)
        for f in b:
            pool[key(f)].append(f)
        rest = []
        for f in a:
            if pool.get(key(f)):
                pool[key(f)].pop()
            else:
                rest.append(f)
        return rest, [f for items in pool.values() for f in items]

    new, gone = unmatched(right, left, lambda f: (f.rule_id, f.file, f.message, f.snippet))
    # Second pass: identical code in another file is a move. Findings without a snippet are about a file itself.
    movable_new = [f for f in new if f.snippet is not None]
    movable_gone = [f for f in gone if f.snippet is not None]
    still_new, still_gone = unmatched(movable_new, movable_gone, lambda f: (f.rule_id, f.message, f.snippet))
    return ([f for f in new if f.snippet is None] + still_new,
            [f for f in gone if f.snippet is None] + still_gone)


def _manifest(integration: Path) -> dict | None:
    try:
        data = json.loads((integration / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _requirements(manifest: dict) -> dict[str, str]:
    out = {}
    for req in manifest.get("requirements") or []:
        if not isinstance(req, str):
            continue
        m = REQ_NAME.match(req)
        is_bare_url = req.lstrip().lower().startswith(("git+", "http://", "https://"))
        key = req if is_bare_url or not m else re.sub(r"[-_.]+", "-", m.group(1)).lower()
        out[key] = req.strip()
    return out


def _manifest_changes(old: Path | None, new: Path, rel: str) -> list[Finding]:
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
    out.extend(Finding("DIFF004", Severity.INFO, f"dependency removed: {req}", rel)
               for name, req in a.items() if name not in b)
    if old and before.get("codeowners") != after.get("codeowners"):
        out.append(Finding("DIFF020", Severity.LOW,
                           f"codeowners changed: {before.get('codeowners')} -> {after.get('codeowners')}", rel))
    return out


def _is_binary(path: Path, name: str) -> bool:
    low = name.lower()
    if low.endswith(".js.gz"):
        return False
    if low.endswith(BINARY_SUFFIXES):
        return True
    try:
        head = path.read_bytes()[:1024]
    except OSError:
        return False
    return head.startswith(MAGIC) and b"\0" in head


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
            for p in touched if p not in b.skipped and _is_binary(b.root / p, p)]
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


def diff_trees(a: Tree, b: Tree, online: bool = False, osv_fetch: deps.Fetcher | None = None) -> DiffReport:
    ra = scan(a.root, online=online, osv_fetch=osv_fetch)
    rb = scan(b.root, online=online, osv_fetch=osv_fetch)
    before, after = _relative(ra.findings, a.root), _relative(rb.findings, b.root)

    old = {_prefix(p, a.root): p for p in find_integrations(a.root)}
    new = {_prefix(p, b.root): p for p in find_integrations(b.root)}
    changed, extra = _file_changes(a, b, sorted(set(old) | set(new)))

    added, resolved = _subtract([f for f in before if f.rule_id != "NET010"],
                                [f for f in after if f.rule_id != "NET010"])
    # A lookup that failed on both sides is not "unchanged": the dependencies were not checked.
    added += [f for f in after if f.rule_id == "DEP000" and f not in added]

    for prefix, integration in new.items():
        if prefix not in old:
            extra.append(Finding("DIFF040", Severity.MEDIUM, "new integration directory", prefix or "."))
        extra += _manifest_changes(old.get(prefix), integration, prefix + "manifest.json")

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

    return DiffReport(
        target="", findings=added + extra, sha_a=a.sha, sha_b=b.sha, score_before=ra.score, score_after=rb.score,
        resolved=resolved, changed_files=changed, new_hosts=new_hosts,
    )


def diff(target: str, ref_a: str, ref_b: str, online: bool = False, osv_fetch: deps.Fetcher | None = None) -> DiffReport:
    """`target` is a local git repository, or OWNER/REPO on GitHub (cloned bare into a temp directory)."""
    with tempfile.TemporaryDirectory(prefix="ha-customs-", ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        if Path(target).is_dir():
            repo = Path(target)
        elif REPO_RE.match(target):
            repo = work / "clone.git"
            git(None, "clone", "--quiet", "--bare", f"https://github.com/{target}.git", str(repo))
        else:
            raise GitError(f"not a directory nor OWNER/REPO: {target!r}")
        # Both sides use the same directory name so that a repo-root integration keeps one identity.
        a = materialize(repo, ref_a, work / "a" / "repo")
        b = materialize(repo, ref_b, work / "b" / "repo")
        report = diff_trees(a, b, online=online, osv_fetch=osv_fetch)
    report.target, report.ref_a, report.ref_b = target, ref_a, ref_b
    return report
