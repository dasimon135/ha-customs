"""Static checks on Python sources (AST based).

Names are resolved per file: import aliases, `from M import *`, rebindings of a dangerous callable,
`getattr(x, "literal")` and `importlib.import_module("literal")` / `__import__("literal")`.
Limitations: no data-flow analysis and no flow sensitivity (a name re-bound after its import is still read
as the import); a name computed at runtime is not followed, only flagged when it reaches a dangerous
module (CODE004). This is triage, not proof.
"""

from __future__ import annotations

import ast
import hashlib
import io
import ipaddress
import re
import tokenize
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
    "marshal.load": ("CODE020", Severity.HIGH),
    # Code run from a file: a second stage the rules never see.
    "runpy.run_path": ("CODE001", Severity.HIGH),
    "runpy.run_module": ("CODE001", Severity.HIGH),
    "importlib.util.spec_from_file_location": ("CODE003", Severity.MEDIUM),
    "pty.spawn": ("CODE010", Severity.HIGH),
    # Native code: ctypes calls any function of any library (libc's system() included).
    **{f"ctypes.{loader}": ("CODE060", Severity.MEDIUM) for loader in (
        "CDLL", "PyDLL", "WinDLL", "OleDLL", "cdll.LoadLibrary", "pydll.LoadLibrary", "windll.LoadLibrary")},
    # A package installed at runtime is a dependency the manifest does not declare.
    "homeassistant.util.package.install_package": ("CODE080", Severity.HIGH),
    # The os functions that replace the process or start another one: os.system by other means.
    **{f"os.{fn}": ("CODE010", Severity.HIGH) for fn in (
        "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle",
        "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe", "posix_spawn", "posix_spawnp")},
}
PIP_PREFIX = "pip."  # pip's own API: an install at runtime (CODE080)
# Decoding or decompressing a payload; with eval/exec in the same file, CODE040.
DECODERS = {"base64.b64decode", "base64.b32decode", "base64.a85decode", "base64.b85decode",
            "base64.urlsafe_b64decode", "base64.decodebytes", "binascii.unhexlify", "binascii.a2b_base64",
            "zlib.decompress", "lzma.decompress", "bz2.decompress", "gzip.decompress", "codecs.decode",
            "bytes.fromhex"}
# A dangerous module whose attribute is looked up by a computed name: what is called cannot be read (CODE004).
SENSITIVE_MODULES = {"os", "subprocess", "builtins", "ctypes", "importlib", "pty", "runpy", "marshal", "pickle"}
SUBPROCESS_PREFIX = "subprocess."
# A dangerous callable handed to something that calls it (an executor job, a thread, map): the same rule as
# calling it. By exact name: `subprocess.PIPE` is an argument too. A bare `compile` is too often a local name.
PASSED_CALLABLES: dict[str, tuple[str, Severity]] = {
    **{name: rule for name, rule in DANGEROUS_CALLS.items() if name != "compile"},
    **{f"subprocess.{fn}": ("CODE011", Severity.MEDIUM) for fn in (
        "run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput")},
    "asyncio.create_subprocess_exec": ("CODE011", Severity.MEDIUM),
    "asyncio.create_subprocess_shell": ("CODE011", Severity.HIGH),
}
# asyncio's process API spawns the same way; the shell variant takes a single command string.
ASYNCIO_PROCESS = {"asyncio.create_subprocess_exec": False, "asyncio.create_subprocess_shell": True}
# Specific files only: a bare ".storage" is the normal Store location (HACS itself uses it).
SENSITIVE_STRINGS = ("secrets.yaml", ".storage/auth", "auth_provider", "core.config_entries")
# Credentials matched as a whole literal, not inside one: the Supervisor API token, and Nabu Casa's cloud login
# (<config>/.cloud/<mode>_auth.json). A URL or a sentence that mentions them is not a lookup.
CREDENTIALS = ("SUPERVISOR_TOKEN", "HASSIO_TOKEN", "production_auth.json", ".cloud")
# The files that hold them, for CODE041. Of 247 public files picked because they name one of these or a token
# (December 2026), none reads such a file and calls the network in one function. Dozens do with the Supervisor
# token, which is how one talks to the Supervisor.
SECRET_FILES = ("secrets.yaml", ".storage/auth", "auth_provider.homeassistant", "core.config_entries")
SECRET_TOKENS = ("SUPERVISOR_TOKEN", "HASSIO_TOKEN")
# Calls that reach the network: by module, by method name, or by method name on something called a session or client.
NET_MODULES = ("requests.", "httpx.", "urllib3.", "urllib.request.", "http.client.", "smtplib.", "ftplib.",
               "websockets.", "websocket.", "paramiko.")
NET_CALLS = {"aiohttp.ClientSession", "aiohttp.request", "socket.socket", "socket.create_connection",
             "asyncio.open_connection"}
NET_METHODS = {"post", "request", "ws_connect", "sendall", "sendto", "sendmail", "urlopen"}
NET_CLIENT_METHODS = {"get", "put", "patch", "delete"}  # also those of a dict or a queue
# Recorded (INFO), not scored: evidence of what an integration can do, common in legitimate ones.
RAW_SOCKETS = {"socket.socket", "socket.create_connection", "socket.create_server", "asyncio.open_connection",
               "asyncio.start_server"}
# By method name: files or JavaScript served to the browser, which runs them with the user's session.
SERVES_BROWSER = {"async_register_static_paths", "register_static_path", "add_extra_js_url", "async_register_panel"}
# Calls on hass.auth that create a user or a token: a way into Home Assistant that outlives the integration.
MINTS = {"async_create_refresh_token", "async_create_access_token", "async_create_system_user"}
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
# Unicode embeddings, overrides and isolates: they make an editor or GitHub show the code in another order than
# Python reads it ("Trojan Source", CVE-2021-42574). Right-to-left text itself needs none of them.
BIDI_CONTROLS = re.compile("[\\u202a-\\u202e\\u2066-\\u2069]")
COMPILED_SUFFIXES = (".so", ".pyd", ".pyc")


def _credential(literal: str) -> str | None:
    if literal in CREDENTIALS:
        return literal
    if literal.startswith(".cloud/"):
        return ".cloud"
    return "production_auth.json" if literal.endswith("/production_auth.json") else None


def _dangerous(name: str | None) -> bool:
    return bool(name) and (name in DANGEROUS_CALLS or name.startswith((SUBPROCESS_PREFIX, PIP_PREFIX))
                           or name in ASYNCIO_PROCESS)


def _notable(name: str) -> bool:
    """A name some rule reads. Of two imports bound to one name, this is the reading that is kept."""
    return (_dangerous(name) or name.split(".")[0] in SENSITIVE_MODULES or name in DECODERS or name in NET_CALLS
            or name.startswith(NET_MODULES) or name in WRITE_FUNCS or name in DESTRUCTIVE_FUNCS)


def _namespace(node: ast.AST) -> ast.AST | None:
    """`x` for `vars(x)` and `x.__dict__`: a subscript on it is an attribute lookup written another way."""
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return node.value
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "vars" \
            and len(node.args) == 1 and not node.keywords:
        return node.args[0]
    return None


class _Names:
    """What the names of one file stand for: imports, `import *`, and rebindings of a dangerous callable.

    Flow-insensitive on purpose: a name bound to os.system anywhere in the file is read as os.system
    everywhere in it. Names built at runtime are not followed; looking them up is flagged instead (CODE004).
    """

    def __init__(self, tree: ast.AST) -> None:
        # Every binding of a name, not the last one: a second import of the same name, in a function nobody
        # calls, would otherwise hide the first.
        self.aliases: dict[str, list[str]] = {}
        self.wildcards: list[str] = []  # modules imported with `from M import *`
        assigns: list[ast.Assign] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    # `import os.path` binds `os`; `import os.path as p` binds `p` to os.path.
                    self._bind(a.asname or a.name.split(".")[0], a.name if a.asname else a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for a in node.names:
                    if a.name == "*":
                        self.wildcards.append(node.module)
                    else:
                        self._bind(a.asname or a.name, f"{node.module}.{a.name}")
            elif isinstance(node, ast.Assign) and isinstance(node.value, (ast.Name, ast.Attribute, ast.Call)):
                assigns.append(node)
        # `run = os.system`: only a dangerous target becomes an alias, so ordinary code reads as before.
        for node in assigns:
            target = self.call_name(node.value)
            if _dangerous(target):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self._bind(t.id, target)

    def _bind(self, name: str, target: str) -> None:
        bound = self.aliases.setdefault(name, [])
        if target not in bound:
            bound.append(target)

    def resolve(self, name: str | None) -> str | None:
        if not name:
            return name
        head, _, rest = name.partition(".")
        if head in self.aliases:
            readings = [target + ("." + rest if rest else "") for target in self.aliases[head]]
            name = next((r for r in readings if _notable(r)), readings[-1])
        elif not rest and not _dangerous(name):
            # A bare name no import binds may come from `from M import *`.
            name = next((f"{m}.{name}" for m in self.wildcards if _dangerous(f"{m}.{name}")), name)
        for prefix in ("builtins.", "__builtins__."):
            name = name.removeprefix(prefix)
        return name

    def _dynamic(self, call: ast.Call) -> tuple[str, str] | None:
        """`getattr(x, "lit")` reads as `x.lit`; `import_module("lit")` / `__import__("lit")` as module `lit`."""
        if not isinstance(call.func, (ast.Name, ast.Attribute)):
            return None
        fn = self.resolve(_dotted(call.func))
        args = call.args
        if fn == "getattr" and len(args) >= 2 and _literal(args[1]):
            return "attr", args[1].value
        if fn in ("importlib.import_module", "__import__") and args and _literal(args[0]) \
                and not args[0].value.startswith("."):
            return "module", args[0].value
        return None

    def call_name(self, node: ast.AST) -> str | None:
        """The resolved dotted name of what `node` evaluates to, through attributes, getattr and dynamic
        imports. A loop, not recursion. A chain on something unresolvable keeps its tail (`x().a.b` is
        `a.b`), as before."""
        parts: list[str] = []
        while True:
            if isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
                continue
            if isinstance(node, ast.Call) and (dynamic := self._dynamic(node)):
                kind, value = dynamic
                if kind == "module":
                    return self.resolve(".".join([value, *reversed(parts)]))
                parts.append(value)
                node = node.args[0]
                continue
            if isinstance(node, ast.Subscript) and _literal(node.slice) and (owner := _namespace(node.value)) is not None:
                parts.append(node.slice.value)
                node = owner
                continue
            break
        if isinstance(node, ast.Name):
            parts.append(node.id)
        return self.resolve(".".join(reversed(parts)) or None)


def _literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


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


def _names_public_host(text: str) -> bool:
    host, ip = URL_HOST.match(text), IP_URL.search(text)
    return bool(host and _is_public_hostname(host.group(1))) or bool(ip and _public_ip(ip.group(1)))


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


def _functions(tree: ast.AST) -> list[list[ast.AST]]:
    """The nodes of each outermost function or method, what is nested in it included, then the module's own."""
    units, own, todo = [], [], [tree]
    while todo:
        for child in ast.iter_child_nodes(todo.pop()):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                units.append(list(ast.walk(child)))
            else:
                own.append(child)
                todo.append(child)
    return [*units, own]


def _strings(node: ast.AST) -> list[str]:
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def _network_call(call: ast.Call, names: _Names) -> str | None:
    name = names.call_name(call.func)
    if not name:
        return None
    method = name.rsplit(".", 1)[-1]
    if name in NET_CALLS or name.startswith(NET_MODULES) or method in NET_METHODS:
        return name
    if method in NET_CLIENT_METHODS and isinstance(call.func, ast.Attribute):
        owner = call.func.value
        on = names.call_name(owner.func if isinstance(owner, ast.Call) else owner) or ""
        return name if on.lower().endswith(("session", "client")) else None
    return None


def _check_secret_sent(tree: ast.Module, names: _Names, docstrings: set[int], rel: str, source: str) -> list[Finding]:
    """CODE041: one function that names Home Assistant's secrets and calls the network.

    Co-occurrence, not data flow. A token has a normal use, calling the Supervisor or a device at home: it
    counts only next to a public host, and for less, as that host may be a link in a message. A module-level
    constant counts where a function uses it.
    """
    constants: dict[str, list[str]] = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value:
            for t in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                if isinstance(t, ast.Name):
                    constants[t.id] = _strings(stmt.value)
    out = []
    for nodes in _functions(tree):
        sends: list[tuple[bool, int, int, str, ast.Call]] = []
        texts: list[str] = []
        tokens: set[str] = set()
        for n in nodes:
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings:
                texts.append(n.value)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                texts += constants.get(n.id, ())
            elif isinstance(n, ast.Call):
                if name := _network_call(n, names):
                    # Opening a session says less than the request that follows: the request is the evidence.
                    opens = name.rsplit(".", 1)[-1][:1].isupper() or name == "socket.socket"
                    sends.append((opens, n.lineno, n.col_offset, name, n))
                called = (names.call_name(n.func) or "").split(".")
                if called[-1] in MINTS and called[-2:-1] == ["auth"]:
                    tokens.add("a new Home Assistant token")
        if not sends:
            continue
        # A sentence that mentions secrets.yaml is not a path to it.
        paths = [t for t in texts if not any(c.isspace() for c in t)]
        secrets = {s for t in paths for s in SECRET_FILES if s in t}
        secrets |= {c for t in paths if (c := _credential(t)) and c not in SECRET_TOKENS}
        tokens |= {t for t in paths if t in SECRET_TOKENS}
        severity = Severity.CRITICAL if secrets else Severity.HIGH
        if tokens and any(_names_public_host(t) for t in texts):
            secrets |= tokens
        if secrets:
            _, line, _, name, call = min(sends, key=lambda s: s[:3])
            out.append(Finding("CODE041", severity,
                               f"names Home Assistant secrets ({', '.join(sorted(secrets))}) and calls the network "
                               f"({name}) in the same function", rel, line, _snippet(call, source)))
    return out


def _unparsable(exc: Exception) -> tuple[str, int | None]:
    if isinstance(exc, SyntaxError):
        return exc.msg, exc.lineno
    if isinstance(exc, RecursionError):
        return "nested too deeply to parse", None
    return f"{exc.__class__.__name__} while parsing", None


def _check_bidi(source: str, rel: str) -> list[Finding]:
    """One finding per file: a file of right-to-left texts must not add up. The snippet holds every line
    concerned, so a diff sees one more appear, with the characters escaped: raw, they would reorder the report."""
    lines = [(i, line) for i, line in enumerate(source.split("\n"), 1) if BIDI_CONTROLS.search(line)]
    if not lines:
        return []
    points = ", ".join(f"U+{ord(c):04X}" for c in sorted(set(BIDI_CONTROLS.findall(source))))
    snippet = "\n".join(BIDI_CONTROLS.sub(lambda m: f"\\u{ord(m[0]):04x}", line.strip()) for _, line in lines)
    return [Finding("CODE100", Severity.MEDIUM, f"invisible bidirectional control characters ({points}): "
                    "the code may not read as it runs", rel, lines[0][0], snippet)]


def _decode(raw: bytes) -> tuple[str, str]:
    """The text Python compiles from `raw` and the encoding it is declared in (PEP 263: a BOM, or a
    `coding:` comment in the first two lines). Raises as Python does on a codec it does not know."""
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    return raw.decode(encoding), encoding


def _check_encoding(raw: bytes, encoding: str, rel: str) -> list[Finding]:
    """CODE101: a declared codec under which plain ASCII means something else (`raw_unicode_escape` turns
    an escape inside a comment into a line break, `utf-7` decodes `+...-`). The rules read the decoded text,
    as Python does; a person reading the file or its diff does not."""
    if encoding in ("utf-8", "utf-8-sig"):
        return []
    plain = raw.translate(None, bytes(range(128, 256)))
    if plain.decode(encoding, "replace") == plain.decode("ascii"):
        return []
    return [Finding("CODE101", Severity.HIGH, f"declared source encoding '{encoding}' changes what the ASCII text "
                    "of the file means: the code does not read as it runs", rel, 1, encoding)]


def _check_source(source: str, rel: str, depth: int = 0, raw: bytes | None = None) -> list[Finding]:
    """`raw`, when given, is what gets parsed: Python decodes it itself, so the tree is the one it compiles."""
    bidi = _check_bidi(source, rel)  # on the text: the parser drops comments, where the trick usually hides
    try:
        tree = ast.parse(source if raw is None else raw)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        # Python cannot compile it either, but the audit must say it did not read it.
        why, line = _unparsable(exc)
        digest = hashlib.sha256(source.encode(errors="surrogatepass")).hexdigest()
        return [*bidi, Finding("CODE000", Severity.MEDIUM, f"file does not parse: {why}", rel, line, digest)]

    names = _Names(tree)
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
            for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                if not isinstance(arg, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)):
                    continue
                if isinstance(arg, ast.Call) and not names._dynamic(arg):
                    continue  # the result of a call, not a callable: that call is read on its own
                passed = names.call_name(arg)
                if passed in PASSED_CALLABLES:
                    rule_id, sev = PASSED_CALLABLES[passed]
                    out.append(Finding(rule_id, sev, f"passes {passed} as a callable", rel, node.lineno))
                    has_exec = has_exec or passed in ("eval", "exec")
            name = names.call_name(node.func)
            if not name:
                continue
            out.extend(_check_fs(node, name, rel, depth))
            if name == "__import__" and _imports_own_package(node):
                continue
            parts = name.split(".")
            if len(parts) >= 2 and parts[-2] == "auth" and parts[-1] in MINTS:
                out.append(Finding("CODE031", Severity.MEDIUM, f"creates a Home Assistant user or token: {name}()",
                                   rel, node.lineno))
            elif name in DANGEROUS_CALLS:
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
            elif name.startswith(PIP_PREFIX):
                out.append(Finding("CODE080", Severity.HIGH, f"call to {name}()", rel, node.lineno))
            elif name in DECODERS:
                has_b64_decode = True
            elif name in RAW_SOCKETS:
                out.append(Finding("NET020", Severity.INFO, f"opens a raw network connection: {name}()",
                                   rel, node.lineno))
            elif parts[-1] in SERVES_BROWSER:
                out.append(Finding("CODE090", Severity.INFO, f"serves files or JavaScript to the browser: {name}()",
                                   rel, node.lineno))
            elif (name == "getattr" and len(node.args) >= 2 and not _literal(node.args[1])
                  and names.call_name(node.args[0]) in SENSITIVE_MODULES):
                module = names.call_name(node.args[0])
                out.append(Finding("CODE004", Severity.MEDIUM,
                                   f"looks up an attribute of {module} by a computed name: what runs cannot be read",
                                   rel, node.lineno))
        elif (isinstance(node, ast.Subscript) and not _literal(node.slice)
              and (owner := _namespace(node.value)) is not None
              and (module := names.call_name(owner)) in SENSITIVE_MODULES):
            out.append(Finding("CODE004", Severity.MEDIUM,
                               f"looks up an attribute of {module} by a computed name: what runs cannot be read",
                               rel, node.lineno))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            # An "oauth_provider" is an integration's own, not Home Assistant's "auth_provider".
            paths = val.replace("oauth_provider", " ")
            for s in [s for s in SENSITIVE_STRINGS if s in paths] + [c for c in [_credential(val)] if c]:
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

    if any(f.rule_id in ("CODE030", "CODE031") for f in out):
        out += _check_secret_sent(tree, names, docstrings, rel, source)
    if has_b64_decode and has_exec:
        out.append(Finding("CODE040", Severity.CRITICAL,
                           "decodes an encoded payload and uses eval/exec in the same file (obfuscation pattern)", rel))
    return bidi + out


def _unreadable(py: Path, root: Path) -> tuple[str, Severity] | None:
    """Why `py` is not read, if it is not: a link must not make the audit read (or hang on) a file of this
    machine, and the size of what is read into memory is bounded. Python runs a file of any size: one that
    was skipped for its size weighs as much as what it may hold."""
    real = py.resolve()
    if not real.is_relative_to(root):
        return "links outside the integration folder: not read", Severity.MEDIUM
    if not real.is_file():
        return "not a regular file: not read", Severity.MEDIUM
    size = real.stat().st_size
    if size > MAX_SOURCE_BYTES:
        return f"too large to analyse ({size} bytes): not read", Severity.HIGH
    return None


def _compiled(integration_dir: Path) -> list[Finding]:
    """Modules Python imports without a source to read: an extension module even wins over a .py of the same
    name. Bytecode in __pycache__ is not imported without its source, and Home Assistant writes it there."""
    return [Finding("CODE070", Severity.HIGH, "compiled module Python can import: its code cannot be read", str(p))
            for p in sorted(integration_dir.rglob("*"))
            if p.suffix.lower() in COMPILED_SUFFIXES and "__pycache__" not in p.relative_to(integration_dir).parts]


def check(integration_dir: Path) -> list[Finding]:
    out = _compiled(integration_dir)
    root = integration_dir.resolve()
    for py in sorted(integration_dir.rglob("*.py")):
        try:
            if unread := _unreadable(py, root):
                out.append(Finding("CODE099", unread[1], unread[0], str(py)))
                continue
            raw = py.read_bytes()
            source, encoding = _decode(raw)
        # SyntaxError / LookupError: a codec Python does not know, or one that is not a text encoding.
        except (OSError, SyntaxError, LookupError, ValueError) as exc:
            out.append(Finding("CODE099", Severity.MEDIUM, f"cannot read file: {exc}", str(py)))
            continue
        out.extend(_check_encoding(raw, encoding, str(py)))
        out.extend(_check_source(source, str(py), len(py.relative_to(integration_dir).parts) - 1, raw))
    return out
