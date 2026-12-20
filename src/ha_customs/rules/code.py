"""Static checks on Python sources (AST based).

Import aliases are resolved per file (`import os as o`, `from subprocess import run as r`).
Limitations: no data-flow analysis; a name re-bound after its import (`o = something_else`) is still
read as the import; `importlib`/`getattr` indirection is not followed. This is triage, not proof.
"""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import re
from dataclasses import replace
from pathlib import Path

from ..models import Finding, Severity

DANGEROUS_CALLS: dict[str, tuple[str, Severity]] = {
    "eval": ("CODE001", Severity.HIGH),
    "exec": ("CODE001", Severity.HIGH),
    "compile": ("CODE002", Severity.MEDIUM),
    "__import__": ("CODE003", Severity.MEDIUM),
    "os.system": ("CODE010", Severity.HIGH),
    "os.popen": ("CODE010", Severity.HIGH),
    "pickle.loads": ("CODE020", Severity.HIGH),
    "pickle.load": ("CODE020", Severity.HIGH),
    "marshal.loads": ("CODE020", Severity.HIGH),
}
SUBPROCESS_PREFIX = "subprocess."
# asyncio's process API spawns the same way; the shell variant takes a single command string.
ASYNCIO_PROCESS = {"asyncio.create_subprocess_exec": False, "asyncio.create_subprocess_shell": True}
# Specific files only: a bare ".storage" is the normal Store location (HACS itself uses it).
SENSITIVE_STRINGS = ("secrets.yaml", ".storage/auth", "auth_provider", "core.config_entries")
# Filesystem writes (CODE050) and destructive operations (CODE051), by resolved call name.
WRITE_FUNCS = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "os.makedirs", "os.mkdir"}
DESTRUCTIVE_FUNCS = {"shutil.rmtree", "shutil.move", "os.remove", "os.unlink", "os.rmdir", "os.removedirs",
                     "os.rename", "os.replace"}
WRITE_METHODS = {"write_text", "write_bytes", "touch", "mkdir"}
DESTRUCTIVE_METHODS = {"unlink", "rmdir", "rename", "replace"}
ABSOLUTE = re.compile(r"^(?:[/~\\]|[A-Za-z]:[\\/])")
URL_HOST = re.compile(r"^https?://([A-Za-z0-9.-]+)", re.IGNORECASE)
IP_URL = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})")
# A URL literal starting with http:// and a host. Bare "http://" (prefix checks) and prose do not match.
PLAIN_HTTP = re.compile(r"^http://([A-Za-z0-9.-]+)", re.IGNORECASE)
# Read into memory whole. The largest legitimate source of the calibration corpus is 27 MB of embedded images.
MAX_SOURCE_BYTES = 64 * 1024 * 1024


def _import_aliases(tree: ast.AST) -> dict[str, str]:
    """Map each locally bound import name to its full dotted target."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                # `import os.path` binds `os`; `import os.path as p` binds `p` to os.path.
                aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                if a.name != "*":
                    aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def _resolve(name: str | None, aliases: dict[str, str]) -> str | None:
    if not name:
        return name
    head, _, rest = name.partition(".")
    if head in aliases:
        return aliases[head] + ("." + rest if rest else "")
    return name


def _dotted(node: ast.AST) -> str | None:
    """`a.b.c` for a chain of attributes. A loop, not recursion: the depth is chosen by the audited code."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts)) or None


def _public_ip(text: str) -> bool:
    """True only for a globally routable address: LAN/loopback literals are placeholders, not C2."""
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def _is_public_hostname(host: str) -> bool:
    """A dotted name that is not .local/.lan/.home. `host`, `your-device-ip` and bare names are placeholders."""
    host = host.lower().rstrip(".")
    if "." not in host or host.endswith((".local", ".lan", ".home", ".internal", ".localdomain")):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return True


def _imports_own_package(call: ast.Call) -> bool:
    """`__import__(__package__ + ".x")`: loading a sibling module of the integration itself."""
    return bool(call.args) and any(
        isinstance(n, ast.Name) and n.id in ("__package__", "__name__") for n in ast.walk(call.args[0])
    )


def _first_leaf(expr: ast.AST) -> ast.AST:
    """The leftmost piece of a path expression: where it is anchored (`Path('/x') / y`, f'{a}/b', a + b)."""
    while True:
        if isinstance(expr, ast.JoinedStr) and expr.values:
            expr = expr.values[0]
        elif isinstance(expr, ast.BinOp):
            expr = expr.left
        elif isinstance(expr, ast.Call) and expr.args and (_dotted(expr.func) or "").split(".")[-1] in (
            "Path", "PurePath", "join", "expanduser"
        ):
            expr = expr.args[0]
        else:
            return expr


def _escapes_integration(expr: ast.AST, depth: int) -> bool:
    """True for a path provably outside the integration folder: absolute, containing '..', or climbing
    above the integration root from `__file__`. `depth` = sub-directories between this file and the root."""
    leaf = _first_leaf(expr)
    if isinstance(leaf, ast.Constant) and isinstance(leaf.value, str) and ABSOLUTE.match(leaf.value):
        return True
    nodes = list(ast.walk(expr))
    if any(isinstance(n, ast.Constant) and isinstance(n.value, str)
           and ".." in re.split(r"[\\/]", n.value) for n in nodes):
        return True
    if any(isinstance(n, ast.Name) and n.id == "__file__" for n in nodes):
        ups = sum(1 for n in nodes if isinstance(n, ast.Attribute) and n.attr == "parent")
        ups += sum(1 for n in nodes if isinstance(n, ast.Call) and (_dotted(n.func) or "").endswith("dirname"))
        for n in nodes:
            if (isinstance(n, ast.Subscript) and isinstance(n.value, ast.Attribute) and n.value.attr == "parents"
                    and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, int)):
                ups += n.slice.value + 1
        return ups > depth + 1
    return False


def _open_writes(node: ast.Call) -> bool:
    mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
    return (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
            and any(c in mode.value for c in "wax+"))


def _check_fs(node: ast.Call, name: str, rel: str, depth: int) -> list[Finding]:
    target: ast.AST | None = None
    rule, sev, what = "CODE050", Severity.MEDIUM, "writes"
    if name == "open" and node.args and _open_writes(node):
        target = node.args[0]
    elif name in WRITE_FUNCS and node.args:
        target = node.args[-1] if name.startswith("shutil.copy") else node.args[0]
    elif name in DESTRUCTIVE_FUNCS and node.args:
        target, rule, sev, what = node.args[0], "CODE051", Severity.HIGH, "deletes or moves"
    elif isinstance(node.func, ast.Attribute) and node.func.attr in WRITE_METHODS:
        target = node.func.value
    elif isinstance(node.func, ast.Attribute) and node.func.attr in DESTRUCTIVE_METHODS:
        target, rule, sev, what = node.func.value, "CODE051", Severity.HIGH, "deletes or moves"
    if target is not None and _escapes_integration(target, depth):
        return [Finding(rule, sev, f"{what} a path outside the integration folder ({name})", rel, node.lineno)]
    return []


def _snippet(node: ast.AST, source: str) -> str:
    """The code behind a finding, independent of layout: what lets a diff tell a changed call from a moved one."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    try:
        return ast.unparse(node)
    except RecursionError:
        # `ast.unparse` recurses: deep code (a 500-term sum) defeats it. The source text, whitespace
        # squashed, is as layout independent; a long one is shortened with a digest of the whole.
        segment = " ".join((ast.get_source_segment(source, node) or "").split())
        if len(segment) <= 200:
            return segment
        return f"{segment[:120]} ... sha256:{hashlib.sha256(segment.encode()).hexdigest()[:16]}"


def _unparsable(exc: Exception) -> tuple[str, int | None]:
    if isinstance(exc, SyntaxError):
        return exc.msg, exc.lineno
    if isinstance(exc, RecursionError):
        return "nested too deeply to parse", None
    return f"{exc.__class__.__name__} while parsing", None


def _check_source(source: str, rel: str, depth: int = 0) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        # Python cannot compile it either, but the audit must say it did not read it.
        why, line = _unparsable(exc)
        digest = hashlib.sha256(source.encode(errors="surrogatepass")).hexdigest()
        return [Finding("CODE000", Severity.MEDIUM, f"file does not parse: {why}", rel, line, digest)]

    aliases = _import_aliases(tree)
    # Docstrings are prose, not network calls: leave them out of the host inventory.
    docstrings = {
        id(n.value) for n in ast.walk(tree)
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)
    }
    out: list[Finding] = []
    has_b64_decode = False
    has_exec = False
    spans: list[tuple[int, ast.AST]] = []  # where each node's findings start in `out`

    for node in ast.walk(tree):
        spans.append((len(out), node))
        if isinstance(node, ast.Call):
            name = _resolve(_dotted(node.func), aliases)
            if not name:
                continue
            out.extend(_check_fs(node, name, rel, depth))
            if name == "__import__" and _imports_own_package(node):
                continue
            if name in DANGEROUS_CALLS:
                rule_id, sev = DANGEROUS_CALLS[name]
                out.append(Finding(rule_id, sev, f"call to {name}()", rel, node.lineno))
                has_exec = has_exec or name in ("eval", "exec")
            elif name.startswith(SUBPROCESS_PREFIX) or name in ASYNCIO_PROCESS:
                shell = ASYNCIO_PROCESS.get(name, False) or any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                sev = Severity.HIGH if shell else Severity.MEDIUM
                out.append(Finding("CODE011", sev, f"call to {name}()" + (" with shell=True" if shell else ""),
                                   rel, node.lineno))
            elif name in ("base64.b64decode", "base64.b32decode", "base64.a85decode", "binascii.unhexlify"):
                has_b64_decode = True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            for s in SENSITIVE_STRINGS:
                if s in val:
                    out.append(Finding("CODE030", Severity.HIGH,
                                       f"references sensitive HA path/data '{s}'", rel, node.lineno))
            host_match = URL_HOST.match(val)
            if host_match and id(node) not in docstrings and _is_public_hostname(host_match.group(1)):
                out.append(Finding("NET010", Severity.INFO, f"contacts host {host_match.group(1).lower()}",
                                   rel, node.lineno))
            ip = IP_URL.search(val)
            http = PLAIN_HTTP.match(val)
            if ip and _public_ip(ip.group(1)):
                out.append(Finding("NET001", Severity.MEDIUM, f"URL with a public raw IP: {val[:80]}", rel, node.lineno))
            elif http and _is_public_hostname(http.group(1)):
                out.append(Finding("NET002", Severity.LOW, f"plain HTTP URL to a public host: {val[:80]}",
                                   rel, node.lineno))

    ends = [start for start, _ in spans[1:]] + [len(out)]
    for (start, node), end in zip(spans, ends, strict=False):
        for i in range(start, end):
            out[i] = replace(out[i], snippet=_snippet(node, source))

    if has_b64_decode and has_exec:
        out.append(Finding("CODE040", Severity.CRITICAL,
                           "decodes an encoded payload and uses eval/exec in the same file (obfuscation pattern)", rel))
    return out


def _unreadable(py: Path, root: Path) -> str | None:
    """Why `py` is not read, if it is not: a link must not make the audit read (or hang on) a file of this
    machine, and the size of what is read into memory is bounded."""
    real = py.resolve()
    if not real.is_relative_to(root):
        return "links outside the integration folder: not read"
    if not real.is_file():
        return "not a regular file: not read"
    size = real.stat().st_size
    if size > MAX_SOURCE_BYTES:
        return f"too large to analyse ({size} bytes): not read"
    return None


def check(integration_dir: Path) -> list[Finding]:
    out: list[Finding] = []
    root = integration_dir.resolve()
    for py in sorted(integration_dir.rglob("*.py")):
        try:
            if why := _unreadable(py, root):
                out.append(Finding("CODE099", Severity.MEDIUM, why, str(py)))
                continue
            source = py.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            out.append(Finding("CODE099", Severity.MEDIUM, f"cannot read file: {exc}", str(py)))
            continue
        out.extend(_check_source(source, str(py), len(py.relative_to(integration_dir).parts) - 1))
    return out
