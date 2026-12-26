"""Audit the release archive users actually install (`hacs.json` `zip_release`) against its git tag.

A release asset is uploaded separately from the tag: nothing forces the two to match. This compares
them file by file and runs the rules on whatever exists only in the archive. The archive is hostile
input: bounded in size, never `extractall`ed, only read.

Network: api.github.com for the release, then the asset URL on github.com, without any token.
"""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from . import health
from .compare import WEB_SUFFIXES, is_binary, relative, subtract
from .gittree import GitError, Tree, clone, materialize, unsafe_path
from .models import Finding, Report, Severity
from .scanner import scan

MAX_DOWNLOAD = 100 * 1024 * 1024
MAX_UNPACKED = 300 * 1024 * 1024
MAX_ENTRIES = 5000
DOC_SUFFIXES = (".md", ".txt", "license", ".ds_store")

Downloader = Callable[[str], bytes]


class TooLarge(OSError):
    """The archive is over an audit limit. Its publisher chose that size, unlike a lookup that failed: what
    Home Assistant would install was not read, and it weighs as much as what it may hold."""


def download(url: str) -> bytes:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname != "github.com":
        raise OSError(f"refusing to download from {url!r}")
    # No Authorization header on purpose: the download redirects to another host.
    request = urllib.request.Request(url, headers={"User-Agent": "ha-customs"})
    with urllib.request.urlopen(request, timeout=60) as resp:
        data = resp.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise TooLarge("release asset is larger than the audit limit")
    return data


def _json(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def hacs_settings(tree: Tree) -> dict:
    return _json(tree.root / "hacs.json") or {}


def unpack(data: bytes, dest: Path) -> tuple[dict[str, str], list[Finding]]:
    """Write every auditable file under `dest`; return {path: sha256}. Contents stay on disk, not in memory."""
    files: dict[str, str] = {}
    problems: list[Finding] = []

    def refuse(name: str, why: str) -> None:
        problems.append(Finding("ZIP006", Severity.MEDIUM, f"in the release zip, {why}", "zip:" + name, snippet=why))

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise TooLarge(f"release zip has more than {MAX_ENTRIES} entries")
        total = 0
        seen: set[str] = set()
        for info in infos:
            name = info.filename
            if info.is_dir():
                continue
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                refuse(name, "a symbolic link: its target is not audited")
                continue
            if unsafe_path(name):
                refuse(name, "an unsafe path: not extracted")
                continue
            if name.lower() in seen:
                # Extraction order decides which one lands on disk.
                refuse(name, "a duplicate entry (same path, or differing only by case)")
                continue
            seen.add(name.lower())
            with archive.open(info) as handle:
                blob = handle.read(MAX_UNPACKED - total + 1)  # declared sizes are not trusted
            total += len(blob)
            if total > MAX_UNPACKED:
                raise TooLarge("release zip unpacks to more than the audit limit")
            try:
                target = dest / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(blob)
            except (OSError, UnicodeError):
                refuse(name, "a file that could not be extracted")
                continue
            files[name] = hashlib.sha256(blob).hexdigest()
    return files, problems


def _git_side(tree: Tree, domain: str | None) -> str | None:
    """Path prefix, in the git tree, of the integration the archive is meant to contain."""
    if (tree.root / "manifest.json").is_file():
        return ""
    candidates = sorted(p for p in tree.files if p.startswith("custom_components/") and p.endswith("/manifest.json")
                        and p.count("/") == 2)
    if domain and f"custom_components/{domain}/manifest.json" in candidates:
        return f"custom_components/{domain}/"
    return candidates[0].removesuffix("manifest.json") if len(candidates) == 1 else None


def _text(blob: bytes) -> bytes:
    return blob.replace(b"\r\n", b"\n")


def _severity(name: str, path: Path) -> Severity:
    low = name.lower()
    if low.endswith((".py", ".pyw")) or is_binary(path, name):
        return Severity.HIGH
    if "__pycache__/" in low:
        return Severity.MEDIUM
    if low.endswith(DOC_SUFFIXES):
        return Severity.INFO
    return Severity.LOW


def _manifest_difference(tagged: Path, shipped: Path) -> Finding | None:
    a, b = _json(tagged), _json(shipped)
    file = "zip:manifest.json"
    if a is None or b is None:
        return Finding("ZIP002", Severity.HIGH, "manifest.json differs from the tag and cannot be parsed", file)
    if a == b:
        return None
    digest = hashlib.sha256(json.dumps(b, sort_keys=True).encode()).hexdigest()
    if {**a, "version": None} == {**b, "version": None}:
        return Finding("ZIP004", Severity.INFO,
                       f"manifest version set at release time: {a.get('version')} -> {b.get('version')}", file,
                       snippet=digest)
    if a.get("requirements") != b.get("requirements"):
        return Finding("ZIP002", Severity.HIGH,
                       f"the zip declares other requirements than the tag: {b.get('requirements')}", file,
                       snippet=digest)
    keys = sorted(k for k in {*a, *b} if k != "version" and a.get(k) != b.get(k))
    return Finding("ZIP002", Severity.MEDIUM, f"manifest.json differs from the tag: {', '.join(keys)}", file,
                   snippet=digest)


def _grouped(rule: str, items: list[tuple[str, str, Severity]]) -> Finding:
    what = "only in the release zip, not in the tag" if rule == "ZIP001" else "differing from the tag"
    web = sum(1 for name, _, _ in items if name.lower().endswith(WEB_SUFFIXES))
    note = f" ({web} JavaScript/HTML, not analysed)" if web else ""
    examples = ", ".join(name for name, _, _ in items[:3])
    # The snippet identifies the whole set, so a diff reports the group again when any member changes.
    digest = hashlib.sha256("".join(f"{n}:{d};" for n, d, _ in items).encode()).hexdigest()
    return Finding(rule, max(s for _, _, s in items), f"{len(items)} non-Python file(s) {what}{note}, e.g. {examples}",
                   "zip:" + items[0][0], snippet=digest)


def compare(tree: Tree, data: bytes, work: Path) -> list[Finding]:
    """Findings describing how the archive `data` differs from the integration in `tree`."""
    dest = work / "zip"
    dest.mkdir(parents=True)
    try:
        shipped, out = unpack(data, dest)
    except TooLarge as exc:
        return [Finding("ZIP000", Severity.HIGH, f"the release zip was not audited: {exc}")]
    # zlib.error / EOFError: a member's compressed stream is corrupt, which the central directory cannot show.
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, zlib.error, EOFError) as exc:
        return [Finding("ZIP000", Severity.MEDIUM, f"the release zip could not be audited: {exc}")]
    domain = (_json(dest / "manifest.json") or {}).get("domain")
    prefix = _git_side(tree, domain if isinstance(domain, str) else None)
    if prefix is None or "manifest.json" not in shipped:
        return [*out, Finding("ZIP000", Severity.MEDIUM,
                              "the release zip does not match any integration of the tag: not compared")]
    tagged = {p.removeprefix(prefix): p for p in tree.files if p.startswith(prefix)}

    # Differences that cannot run inside Home Assistant's Python process: one line per rule, not per file
    # (a built frontend is hundreds of them).
    quiet: dict[str, list[tuple[str, str, Severity]]] = {"ZIP001": [], "ZIP002": []}

    for name, digest in sorted(shipped.items()):
        if name not in tagged:
            sev = _severity(name, dest / name)
            if sev <= Severity.LOW:
                quiet["ZIP001"].append((name, digest, sev))
            else:
                out.append(Finding("ZIP001", sev, "only in the release zip, not in the tag", "zip:" + name,
                                   snippet=digest))
            continue
        original = tree.root / tagged[name]
        if name == "manifest.json":
            found = _manifest_difference(original, dest / name)
            if found:
                out.append(found)
            continue
        try:
            same = _text(original.read_bytes()) == _text((dest / name).read_bytes())
        except OSError:
            continue  # the tag side was unauditable and is reported as such
        if not same and name.lower().endswith(".json"):
            same = _json(original) is not None and _json(original) == _json(dest / name)
        if not same:
            sev = _severity(name, dest / name)
            if sev <= Severity.LOW:
                quiet["ZIP002"].append((name, digest, sev))
            else:
                out.append(Finding("ZIP002", sev, "differs from the same file in the tag", "zip:" + name,
                                   snippet=digest))

    for rule, items in quiet.items():
        if items:
            out.append(_grouped(rule, items))

    missing = sorted(n for n in tagged if n not in shipped)
    if missing:
        out.append(Finding("ZIP003", Severity.INFO,
                           f"{len(missing)} file(s) of the tag are not in the zip, e.g. {', '.join(missing[:3])}"))

    # What the rules see in the archive and not in the tag.
    git_dir = tree.root / prefix if prefix else tree.root
    in_tag = relative(scan(git_dir).findings, git_dir)
    in_zip = relative(scan(dest).findings, dest)
    new, _ = subtract([f for f in in_tag if f.rule_id != "NET010"], [f for f in in_zip if f.rule_id != "NET010"])
    out += [replace(f, message="only in the release zip: " + f.message, file="zip:" + f.file if f.file else None)
            # Manifest differences are ZIP002, and a compiled module only in the zip is already ZIP001 (HIGH).
            for f in new if not f.rule_id.startswith("MAN") and f.rule_id != "CODE070"]
    known = {f.message for f in in_tag if f.rule_id == "NET010"}
    for f in {f.message: f for f in in_zip if f.rule_id == "NET010" and f.message not in known}.values():
        host = f.message.removeprefix("contacts host ")
        out.append(Finding("ZIP005", Severity.LOW, f"host named only in the release zip: {host}", "zip:" + f.file,
                           f.line, snippet=host))
    return out


def audit(
    tree: Tree,
    repo: str,
    tag: str,
    work: Path,
    fetch: health.Fetcher | None = None,
    fetch_asset: Downloader | None = None,
) -> list[Finding]:
    """Empty when `hacs.json` at this tag does not install from a release archive."""
    settings = hacs_settings(tree)
    if not settings.get("zip_release"):
        return []
    filename = settings.get("filename")
    if not isinstance(filename, str):
        return [Finding("ZIP000", Severity.MEDIUM, "zip_release is set but hacs.json names no filename")]
    try:
        quoted = urllib.parse.quote(tag, safe="")
        release = (fetch or health.github_fetch)(f"{health.API}/repos/{repo}/releases/tags/{quoted}")
        assets = {a.get("name"): a.get("browser_download_url") for a in (release or {}).get("assets", [])}
        if filename not in assets:
            return [Finding("ZIP000", Severity.MEDIUM,
                            f"zip_release is set but release {tag} has no asset named {filename}")]
        data = (fetch_asset or download)(assets[filename])
    except TooLarge as exc:
        return [Finding("ZIP000", Severity.HIGH, f"the release zip was not audited: {exc}")]
    except (OSError, ValueError) as exc:
        # Never silent: an archive that was not read must not look like a matching one.
        return [Finding("ZIP000", Severity.INFO, f"release lookup failed, the zip was not audited: {exc}")]
    return compare(tree, data, work)


def previous(repo: str, tag: str, fetch: health.Fetcher | None = None) -> str | None:
    """The release users update from to reach `tag`: the one published just before it, and a stable one
    when `tag` is stable (beta testers came from anywhere). None for a first release. Drafts never count.
    Raises OSError when GitHub cannot be read: an unknown starting point must not look like a first release.
    """
    listing = (fetch or health.github_fetch)(f"{health.API}/repos/{repo}/releases?per_page=100")
    if not isinstance(listing, list):
        raise OSError(f"could not list the releases of {repo}")
    releases = sorted((r for r in listing if isinstance(r, dict) and not r.get("draft") and r.get("published_at")
                       and isinstance(r.get("tag_name"), str)), key=lambda r: r["published_at"])
    current = next((r for r in releases if r["tag_name"] == tag), None)
    before = [r for r in releases if r is not current
              and (current is None or r["published_at"] < current["published_at"])]
    if current is not None and not current.get("prerelease"):
        before = [r for r in before if not r.get("prerelease")]
    return before[-1]["tag_name"] if before else None


def check(repo: str, tag: str, fetch: health.Fetcher | None = None, fetch_asset: Downloader | None = None) -> Report:
    """Standalone audit of one release of OWNER/REPO."""
    if not health.REPO_RE.match(repo):
        raise GitError(f"not an OWNER/REPO string: {repo!r}")
    with tempfile.TemporaryDirectory(prefix="ha-customs-", ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        tree = materialize(clone(repo, work / "clone.git", [tag]), tag, work / "tag" / "repo")
        report = Report(target=f"{repo} {tag}", kind="release")
        if not hacs_settings(tree).get("zip_release"):
            report.findings.append(Finding("ZIP007", Severity.INFO,
                                           "no zip_release: installs come from the tag itself, nothing to compare"))
        report.findings += audit(tree, repo, tag, work, fetch, fetch_asset)
    return report
