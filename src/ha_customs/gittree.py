"""Read a git commit into a directory without trusting the repository.

Not `git archive`: it obeys `export-ignore` / `export-subst` from the audited tree, so a repository
could hide a file from the audit. Not `git checkout`: it runs filters. Only plumbing (`rev-parse`,
`ls-tree`, `cat-file`) is used and blobs are written byte for byte.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

SYMLINK = "120000"
SUBMODULE = "160000"
GIT_TIMEOUT = 300  # seconds; a clone of a large repository on a slow link stays well under this


class GitError(Exception):
    pass


@dataclass
class Tree:
    sha: str
    root: Path
    files: dict[str, tuple[str, str]] = field(default_factory=dict)  # path -> (mode, object id)
    skipped: dict[str, str] = field(default_factory=dict)  # path -> why it could not be audited


def git(repo: Path | None, *args: str, data: bytes | None = None) -> bytes:
    cmd = ["git", *(["-C", str(repo)] if repo else []), *args]
    try:
        proc = subprocess.run(cmd, input=data, capture_output=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                              check=False, timeout=GIT_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git {args[0]} timed out after {GIT_TIMEOUT} s") from exc
    if proc.returncode:
        raise GitError(proc.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
    return proc.stdout


def clone(repo: str, dest: Path) -> Path:
    """Bare clone of a public GitHub repository (OWNER/REPO): nothing is checked out."""
    git(None, "clone", "--quiet", "--bare", f"https://github.com/{repo}.git", str(dest))
    return dest


def resolve(repo: Path, ref: str) -> str:
    if ref.startswith("-"):
        raise GitError(f"invalid ref: {ref!r}")
    return git(repo, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()


def unsafe_path(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return path.startswith("/") or any(p in ("..", "") or p.lower() == ".git" or "\\" in p or ":" in p for p in parts)


def materialize(repo: Path, ref: str, dest: Path) -> Tree:
    tree = Tree(resolve(repo, ref), dest)
    dest.mkdir(parents=True, exist_ok=True)
    listing = git(repo, "ls-tree", "-r", "-z", "--full-tree", tree.sha)
    seen: set[str] = set()
    wanted: list[tuple[str, str]] = []
    for entry in filter(None, listing.split(b"\0")):
        meta, _, raw = entry.partition(b"\t")
        mode, _, oid = meta.decode().split()
        path = raw.decode("utf-8", errors="surrogateescape")
        tree.files[path] = (mode, oid)
        if mode == SYMLINK:
            tree.skipped[path] = "symbolic link: its target is not audited"
        elif mode == SUBMODULE:
            tree.skipped[path] = "git submodule: its content is not audited"
        elif unsafe_path(path):
            tree.skipped[path] = "unsafe path: not extracted"
        elif path.lower() in seen:
            # On a case-insensitive disk the second file would silently replace the first.
            tree.skipped[path] = "collides with another path differing only by case"
        else:
            seen.add(path.lower())
            wanted.append((path, oid))

    out = git(repo, "cat-file", "--batch", data="".join(oid + "\n" for _, oid in wanted).encode())
    pos = 0
    for path, _ in wanted:
        end = out.index(b"\n", pos)
        size = int(out[pos:end].split()[2])
        blob = out[end + 1 : end + 1 + size]
        pos = end + 1 + size + 1
        target = dest / path
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
        except (OSError, UnicodeError) as exc:
            tree.skipped[path] = f"could not be extracted: {exc.__class__.__name__}"
    return tree
