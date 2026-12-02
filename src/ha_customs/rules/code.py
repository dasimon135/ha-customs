"""Static checks on Python sources (AST based).

Import aliases are resolved per file (`import os as o`, `from subprocess import run as r`).
Limitations: no data-flow analysis; a name re-bound after its import (`o = something_else`) is still
read as the import; `importlib`/`getattr` indirection is not followed. This is triage, not proof.
"""

from __future__ import annotations

import ast
import ipaddress
import re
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
IP_URL = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})")
# A URL literal starting with http:// and a host. Bare "http://" (prefix checks) and prose do not match.
PLAIN_HTTP = re.compile(r"^http://([A-Za-z0-9.-]+)", re.IGNORECASE)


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
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return None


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


def _check_source(source: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [Finding("CODE000", Severity.MEDIUM, f"file does not parse: {exc.msg}", rel, exc.lineno)]

    aliases = _import_aliases(tree)
    out: list[Finding] = []
    has_b64_decode = False
    has_exec = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _resolve(_dotted(node.func), aliases)
            if not name:
                continue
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
            ip = IP_URL.search(val)
            http = PLAIN_HTTP.match(val)
            if ip and _public_ip(ip.group(1)):
                out.append(Finding("NET001", Severity.MEDIUM, f"URL with a public raw IP: {val[:80]}", rel, node.lineno))
            elif http and _is_public_hostname(http.group(1)):
                out.append(Finding("NET002", Severity.LOW, f"plain HTTP URL to a public host: {val[:80]}",
                                   rel, node.lineno))

    if has_b64_decode and has_exec:
        out.append(Finding("CODE040", Severity.CRITICAL,
                           "decodes an encoded payload and uses eval/exec in the same file (obfuscation pattern)", rel))
    return out


def check(integration_dir: Path) -> list[Finding]:
    out: list[Finding] = []
    for py in sorted(integration_dir.rglob("*.py")):
        try:
            source = py.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            out.append(Finding("CODE099", Severity.MEDIUM, f"cannot read file: {exc}", str(py)))
            continue
        out.extend(_check_source(source, str(py)))
    return out
