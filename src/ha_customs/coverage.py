"""Coverage: what an audit read, and what it could not.

A low score only speaks for the code that was read. JavaScript runs in the browser and is never analysed,
binaries and compiled modules cannot be read, a file may not parse, a release archive may not have been
compared with its tag: each leaves the audit incomplete, and says where.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from .compare import WEB_SUFFIXES, is_binary
from .models import Finding
from .rules.code import COMPILED_SUFFIXES

# Findings that mean "this file was not analysed", and among them those about a counted Python file.
UNREAD = {"CODE000", "CODE099", "CODE070", "DIFF050"}
UNREAD_PYTHON = {"CODE000", "CODE099"}


def count_files(folder: Path) -> dict[str, int]:
    """Python files, JavaScript/HTML files and other binaries of an installed integration folder.
    Compiled modules are CODE070 findings, and bytecode in __pycache__ is Home Assistant's own."""
    counts = {"python": 0, "javascript": 0, "binaries": 0}
    for path in folder.rglob("*"):
        name = path.name.lower()
        if "__pycache__" in path.relative_to(folder).parts:
            continue
        if name.endswith(".py"):
            counts["python"] += 1  # the same set code.check reads or reports as unread
        elif name.endswith(WEB_SUFFIXES):
            counts["javascript"] += 1
        elif path.suffix.lower() in COMPILED_SUFFIXES:
            continue
        # Only a regular file is opened: a link or a device could make the count read forever.
        elif not path.is_symlink() and path.is_file() and is_binary(path, name):
            counts["binaries"] += 1
    return counts


def coverage(findings: Iterable[Finding], counted: dict, root: str | None = None,
             release_zip: bool | None = None) -> dict:
    """`counted`: python, javascript, binaries and online (whether the OSV lookup was asked for).
    `release_zip`: None when the integration does not install from a release archive."""
    findings = list(findings)
    not_read = sorted({f.to_dict(root)["file"] for f in findings if f.rule_id in UNREAD and f.file})
    python_unread = {f.to_dict(root)["file"] for f in findings
                     if f.rule_id in UNREAD_PYTHON and f.file and not f.file.startswith("zip:")}
    complete = not not_read and not counted["javascript"] and not counted["binaries"] and release_zip is not False
    return {
        "complete": complete,
        "python_read": max(0, counted["python"] - len(python_unread)),
        "not_read": not_read,
        "javascript": counted["javascript"],
        "binaries": counted["binaries"],
        "release_zip": release_zip,
        "dependencies_checked": bool(counted["online"]) and not any(f.rule_id == "DEP000" for f in findings),
    }


def gaps(cov: dict | None) -> list[str]:
    """What the audit did not read, as short phrases; empty when it read everything (or when there is no
    coverage: a report not built from files). The paths are left out: they are untrusted text."""
    if not cov:
        return []
    out = []
    if cov["not_read"]:
        out.append(f"{len(cov['not_read'])} file(s) not read")
    if cov["javascript"]:
        out.append(f"{cov['javascript']} JavaScript/HTML file(s) not analysed")
    if cov["binaries"]:
        out.append(f"{cov['binaries']} binary or script file(s) not analysed")
    if cov["release_zip"] is False:
        out.append("release zip not compared with its tag")
    return out
