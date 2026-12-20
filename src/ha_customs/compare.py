"""Shared helpers to compare two sets of files and findings (version diffs, release archives)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from .models import Finding

BINARY_SUFFIXES = (".so", ".pyd", ".dll", ".dylib", ".exe", ".pyc", ".bin", ".wasm", ".whl", ".zip", ".tar", ".gz",
                   ".sh", ".apk", ".ipa", ".jar", ".msi", ".deb", ".rpm", ".bat", ".cmd", ".ps1")
WEB_SUFFIXES = (".js", ".mjs", ".html", ".js.gz", ".js.br")
COMPRESSED_WEB = tuple(f"{kind}.{packer}" for kind in (".js", ".mjs", ".css", ".html", ".map", ".json", ".svg")
                       for packer in ("gz", "br"))
MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe")


def is_binary(path: Path, name: str) -> bool:
    low = name.lower()
    if low.endswith(COMPRESSED_WEB):
        return False  # pre-compressed frontend assets served as they are
    if low.endswith(BINARY_SUFFIXES):
        return True
    try:
        with path.open("rb") as fh:  # the head only: the file may be large
            head = fh.read(1024)
    except OSError:
        return False
    return head.startswith(MAGIC) and b"\0" in head


def relative(findings: list[Finding], root: Path) -> list[Finding]:
    out = []
    for f in findings:
        if f.file:
            f = replace(f, file=Path(f.file).relative_to(root).as_posix(),
                        message=f.message.replace(str(root), "."))
        out.append(f)
    return out


def subtract(left: list[Finding], right: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """(new in `right`, gone from `left`): multiset difference ignoring line numbers; moved code cancels out."""

    def unmatched(a: list[Finding], b: list[Finding], key: Callable) -> tuple[list[Finding], list[Finding]]:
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
