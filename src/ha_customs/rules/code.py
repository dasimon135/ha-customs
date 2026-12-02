"""Static checks on Python sources (AST based).

Limitations: no data-flow analysis and import aliases are not resolved
(`import os as o; o.system(...)` is missed). This is triage, not proof.
"""

from __future__ import annotations

import ast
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
# Specific files only: a bare ".storage" is the normal Store location (HACS itself uses it).
SENSITIVE_STRINGS = ("secrets.yaml", ".storage/auth", "auth_provider", "core.config_entries")
IP_URL = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}")
PLAIN_HTTP = re.compile(r"http://(?!localhost|127\.|homeassistant)", re.IGNORECASE)


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return None


def _check_source(source: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [Finding("CODE000", Severity.MEDIUM, f"file does not parse: {exc.msg}", rel, exc.lineno)]

    out: list[Finding] = []
    has_b64_decode = False
    has_exec = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if not name:
                continue
            if name in DANGEROUS_CALLS:
                rule_id, sev = DANGEROUS_CALLS[name]
                out.append(Finding(rule_id, sev, f"call to {name}()", rel, node.lineno))
                has_exec = has_exec or name in ("eval", "exec")
            elif name.startswith(SUBPROCESS_PREFIX):
                shell = any(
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
            if IP_URL.search(val):
                out.append(Finding("NET001", Severity.MEDIUM, f"URL with a raw IP: {val[:80]}", rel, node.lineno))
            elif PLAIN_HTTP.search(val):
                out.append(Finding("NET002", Severity.LOW, f"plain HTTP URL: {val[:80]}", rel, node.lineno))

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
