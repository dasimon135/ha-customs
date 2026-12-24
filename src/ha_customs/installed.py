"""Whether an installed folder is what an audit read.

An audit reads a tag, or a release zip, from GitHub; the install downloads it again, later. In between a
tag can move and an asset can be replaced. And without `zip_release` HACS installs GitHub's archive of the
tag, which obeys .gitattributes (`export-subst`, `export-ignore`) where the audit reads the git tree itself.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from .compare import WEB_SUFFIXES, is_binary

NOT_READ = "not read"  # never the digest of a file: what is there cannot be vouched for


@dataclass(frozen=True)
class Drift:
    modified: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    @property
    def matches(self) -> bool:
        """Nothing runs that the audit did not read. A missing file is told, but runs nothing."""
        return not self.modified and not self.unexpected


def _digest(path: Path) -> str:
    data = path.read_bytes()
    if b"\0" not in data:
        # A checkout rule in .gitattributes may rewrite the line endings of a text file, not its meaning.
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def fingerprints(folder: Path) -> dict[str, str]:
    """{path: digest} of the files of an integration that can run: Python, binaries and scripts, JavaScript,
    and the manifest, which names the packages to install. An integration may write data into its own folder,
    and Python writes __pycache__: neither is listed."""
    root = folder.resolve()
    out: dict[str, str] = {}
    for path in sorted(folder.rglob("*")):
        name = path.relative_to(folder).as_posix()
        if "__pycache__" in name.split("/"):
            continue
        if path.is_symlink():
            real = path.resolve()
            if not real.is_relative_to(root) or not real.is_file():
                out[name] = NOT_READ  # not opened: it may be anything on this machine
                continue
        if not path.is_file():
            continue
        if name == "manifest.json" or name.lower().endswith((".py", ".pyw", *WEB_SUFFIXES)) or is_binary(path, name):
            try:
                out[name] = _digest(path)
            except OSError:
                out[name] = NOT_READ
    return out


def compare(expected: dict[str, str], folder: Path) -> Drift:
    found = fingerprints(folder)
    return Drift(
        modified=sorted(n for n, digest in found.items() if n in expected
                        and (digest == NOT_READ or digest != expected[n])),
        unexpected=sorted(n for n in found if n not in expected),
        missing=sorted(n for n in expected if n not in found),
    )
