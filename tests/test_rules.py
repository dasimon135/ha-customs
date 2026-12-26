import json

import pytest

from ha_customs import Severity, scan


def make(tmp_path, manifest=None, code=""):
    d = tmp_path / "custom_components" / "demo"
    d.mkdir(parents=True)
    m = {"domain": "demo", "name": "Demo", "version": "1.0.0", "codeowners": ["@a"],
         "documentation": "https://x", "iot_class": "local_polling", "requirements": ["foo==1.0"]}
    m.update(manifest or {})
    (d / "manifest.json").write_text(json.dumps(m))
    (d / "__init__.py").write_text(code)
    return tmp_path


def ids(report):
    return {f.rule_id for f in report.findings}


def test_clean_integration(tmp_path):
    r = scan(make(tmp_path, code="import logging\n"))
    assert r.score == 0 and r.level == "low"


def test_unpinned_and_vcs_requirements(tmp_path):
    r = scan(make(tmp_path, {"requirements": ["foo", "bar @ git+https://github.com/x/y"]}))
    assert {"MAN010", "MAN011"} <= ids(r)


def test_dangerous_calls(tmp_path):
    code = "import os, subprocess\nos.system('ls')\nsubprocess.run('ls', shell=True)\neval('1')\n"
    r = scan(make(tmp_path, code=code))
    assert {"CODE001", "CODE010", "CODE011"} <= ids(r)
    assert any(f.severity == Severity.HIGH for f in r.findings)


def test_obfuscation_is_critical(tmp_path):
    code = "import base64\nexec(base64.b64decode('cHJpbnQoMSk='))\n"
    r = scan(make(tmp_path, code=code))
    assert "CODE040" in ids(r)
    assert r.score >= 40


def test_sensitive_paths_and_raw_ip(tmp_path):
    code = "p = 'secrets.yaml'\nu = 'http://45.33.32.156/x'\n"
    r = scan(make(tmp_path, code=code))
    assert {"CODE030", "NET001"} <= ids(r)


def test_missing_manifest(tmp_path):
    d = tmp_path / "custom_components" / "demo"
    d.mkdir(parents=True)
    assert "MAN001" in ids(scan(tmp_path))


# --- calibration regressions (false positives and misses found on the real corpus) ---


def test_asyncio_subprocess_is_flagged(tmp_path):
    spawn = (
        "import asyncio\n"
        "async def f():\n"
        "    await asyncio.create_subprocess_exec('ffmpeg', '-i', 'x')\n"
    )
    r = scan(make(tmp_path, code=spawn))
    assert [f.severity for f in r.findings if f.rule_id == "CODE011"] == [Severity.MEDIUM]
    shell = "import asyncio\nasync def f(c):\n    await asyncio.create_subprocess_shell(c)\n"
    r = scan(make(tmp_path / "b", code=shell))
    assert [f.severity for f in r.findings if f.rule_id == "CODE011"] == [Severity.HIGH]
    # Negative: asyncio.sleep is not process spawning.
    assert "CODE011" not in ids(scan(make(tmp_path / "c", code="import asyncio\nasyncio.sleep(1)\n")))


def test_http_literals(tmp_path):
    # Positive: cleartext to a public host.
    assert "NET002" in ids(scan(make(tmp_path, code="u = 'http://api.example.com/v1'\n")))


def test_http_placeholders_and_lan_are_not_flagged(tmp_path):
    code = (
        "a = 'http://'\n"
        "b = 'http://your-device-ip:7070'\n"
        "c = 'http://192.168.1.20/status'\n"
        "d = 'http://printer.local/x'\n"
        "e = 'One player, reached at `http://host:port`.'\n"
        "f = 'http://localhost:8123'\n"
    )
    assert not ids(scan(make(tmp_path, code=code))) & {"NET001", "NET002"}


def test_raw_ip_private_vs_public(tmp_path):
    assert "NET001" in ids(scan(make(tmp_path, code="u = 'https://45.33.32.156/x'\n")))  # not private
    assert "NET001" in ids(scan(make(tmp_path / "b", code="u = 'http://8.8.8.8/x'\n")))
    assert "NET001" not in ids(scan(make(tmp_path / "c", code="u = 'http://10.0.0.5/x'\n")))


def test_requirement_range_is_info_not_scored(tmp_path):
    r = scan(make(tmp_path, {"requirements": ["foo>=1.2"]}))
    assert "MAN012" in ids(r) and "MAN011" not in ids(r) and r.score == 0


def test_requirement_without_constraint_is_low(tmp_path):
    r = scan(make(tmp_path, {"requirements": ["foo"]}))
    assert "MAN011" in ids(r) and r.score == 1


def test_dynamic_import_of_own_package_is_ignored(tmp_path):
    ok = "m = __import__(__package__ + '.sibling', fromlist=['x'])\n"
    assert "CODE003" not in ids(scan(make(tmp_path, code=ok)))
    bad = "m = __import__(name_from_network)\n"
    assert "CODE003" in ids(scan(make(tmp_path / "b", code=bad)))


# --- import aliases ---


def test_aliased_calls_are_resolved(tmp_path):
    code = "import os as o\nfrom subprocess import run as r, Popen\no.system('x')\nr('x', shell=True)\nPopen(['x'])\n"
    got = [(f.rule_id, f.severity) for f in scan(make(tmp_path, code=code)).findings]
    assert ("CODE010", Severity.HIGH) in got and ("CODE011", Severity.HIGH) in got
    assert got.count(("CODE011", Severity.MEDIUM)) == 1  # Popen without shell


def test_same_name_from_another_module_is_not_flagged(tmp_path):
    # `run` and `system` imported from unrelated modules must not be read as subprocess/os.
    code = "from mylib import run, system\nrun('x', shell=True)\nsystem('x')\nimport os.path\nos.path.join('a')\n"
    assert not ids(scan(make(tmp_path, code=code))) & {"CODE010", "CODE011"}


# --- writes outside the integration folder ---


def test_writes_outside_are_flagged(tmp_path):
    code = (
        "import shutil, os\n"
        "from pathlib import Path\n"
        "open('/etc/x', 'w')\n"
        "open('../up.txt', mode='a')\n"
        "Path('~/.ssh/authorized_keys').write_text('k')\n"
        "Path(__file__).parent.parent.joinpath('other').write_text('x')\n"
        "shutil.rmtree('/config/custom_components/hacs')\n"
        "os.remove('C:/Windows/x')\n"
    )
    got = [f.rule_id for f in scan(make(tmp_path, code=code)).findings]
    assert got.count("CODE050") == 4 and got.count("CODE051") == 2


def test_legitimate_paths_are_not_flagged(tmp_path):
    code = (
        "import shutil, os\n"
        "from pathlib import Path\n"
        "def f(hass, base, name):\n"
        "    open(hass.config.path('x.json'), 'w')\n"
        "    open(Path(__file__).parent / 'data.json', 'w')\n"
        "    open(f'{base}/sub/x.txt', 'w')\n"
        "    open(base + '/x.txt', 'w')\n"
        "    open('/etc/hosts')\n"
        "    open('/etc/hosts', 'r')\n"
        "    shutil.rmtree(base)\n"
        "    os.remove(os.path.join(base, 'x'))\n"
        "    Path(name).write_text('x')\n"
    )
    assert not ids(scan(make(tmp_path, code=code))) & {"CODE050", "CODE051"}


def test_file_parent_depends_on_subfolder_depth(tmp_path):
    root = make(tmp_path, code="")
    sub = root / "custom_components" / "demo" / "sub"
    sub.mkdir()
    # From demo/sub/x.py, .parent.parent is the integration root: fine.
    (sub / "x.py").write_text("from pathlib import Path\nPath(__file__).parent.parent.joinpath('c').write_text('x')\n")
    assert not ids(scan(root)) & {"CODE050"}
    (sub / "y.py").write_text("from pathlib import Path\nPath(__file__).parent.parent.parent.joinpath('c').write_text('x')\n")
    assert "CODE050" in ids(scan(root))


# --- network host inventory ---


def test_host_inventory(tmp_path):
    code = (
        "A = 'https://api.example.com/v1'\n"
        "B = f'https://api.example.com/{1}/x'\n"
        "C = 'http://45.33.32.156/c'\n"
    )
    r = scan(make(tmp_path, code=code))
    assert r.hosts == {"45.33.32.156": 1, "api.example.com": 2}
    assert r.to_dict()["hosts"] == r.hosts
    assert r.score == 5  # only the raw-IP URL (NET001) scores; the inventory itself is free


def test_host_inventory_ignores_local_prose_and_placeholders(tmp_path):
    code = (
        '"""Docs at https://docs.example.com/x."""\n'
        "def f():\n"
        '    """See https://other.example.org."""\n'
        "a = 'http://'\n"
        "b = 'http://localhost:8123/x'\n"
        "c = 'http://192.168.1.2/x'\n"
        "d = 'http://printer.local/x'\n"
        "e = 'https://your-device/x'\n"
        "f = 'see https://prose.example.net for details'\n"
    )
    assert scan(make(tmp_path, code=code)).hosts == {}


# --- OSV dependency lookup (never touches the network: the fetcher is injected) ---


def test_osv_flags_vulnerable_pinned_requirement(tmp_path):
    seen = {}

    def fake(payload):
        seen.update(payload)
        return {"results": [{"vulns": [{"id": "GHSA-aaaa"}, {"id": "PYSEC-1"}]}, {}]}

    root = make(tmp_path, {"requirements": ["old-lib[x]==1.0.0", "clean==2.0"]})
    r = scan(root, online=True, osv_fetch=fake)
    hit = [f for f in r.findings if f.rule_id == "DEP001"]
    assert len(hit) == 1 and "old-lib==1.0.0" in hit[0].message and "GHSA-aaaa" in hit[0].message
    assert seen["queries"][0] == {"package": {"name": "old-lib", "ecosystem": "PyPI"}, "version": "1.0.0"}


def test_osv_skips_unpinned_and_is_off_by_default(tmp_path):
    def boom(payload):
        raise AssertionError("must not be called")

    root = make(tmp_path, {"requirements": ["foo>=1", "bar", "baz @ git+https://x/y"]})
    scan(root, online=True, osv_fetch=boom)  # nothing to look up: no call
    root2 = make(tmp_path / "b", {"requirements": ["foo==1"]})
    assert not [f for f in scan(root2, osv_fetch=boom).findings if f.rule_id.startswith("DEP")]


def test_osv_failure_is_reported_not_silent(tmp_path):
    def down(payload):
        raise OSError("network unreachable")

    r = scan(make(tmp_path, {"requirements": ["foo==1"]}), online=True, osv_fetch=down)
    assert "DEP000" in ids(r) and "DEP001" not in ids(r) and r.score == 0


# --- project health (GitHub API: the fetcher is injected, tests never touch the network) ---

import base64 as _b64
from datetime import UTC, datetime

NOW = datetime(2026, 12, 2, tzinfo=UTC)


def gh(**over):
    """A fake GitHub: healthy by default, override pieces by URL suffix."""
    data = {
        "/repos/o/r": {"archived": False, "fork": False, "stargazers_count": 3, "pushed_at": "2026-11-30T00:00:00Z"},
        "/repos/o/r/commits?per_page=1": [{"commit": {"committer": {"date": "2026-11-30T00:00:00Z"}}}],
        "/repos/o/r/contributors?per_page=100": [{}, {}],
        "/repos/o/r/releases?per_page=1": [{"tag_name": "v1"}],
        "/repos/o/r/tags?per_page=1": [{"name": "v1"}],
        "/users/o": {"type": "User", "created_at": "2018-01-01T00:00:00Z"},
        "/repos/o/r/contents/hacs.json": {"content": _b64.b64encode(b'{"homeassistant": "2024.1.0"}').decode()},
        "pypi.org/pypi/homeassistant/json": {"info": {"version": "2026.11.3"}},
    }
    data.update(over)

    def fetch(url):
        for suffix, value in data.items():
            if url.endswith(suffix):
                return value
        raise AssertionError(f"unexpected URL {url}")

    return fetch


def health_ids(tmp_path, **over):
    r = scan(make(tmp_path), github_repo="o/r", github_fetch=gh(**over), now=NOW)
    return r, {f.rule_id for f in r.findings}


def test_healthy_project_scores_zero(tmp_path):
    r, got = health_ids(tmp_path)
    assert not {i for i in got if i.startswith("HEALTH")} and r.score == 0
    assert r.health["contributors"] == 2 and r.health["ha_min"] == "2024.1.0"
    assert r.to_dict()["health"] == r.health


def test_stale_archived_young_fork_and_untagged(tmp_path):
    r, got = health_ids(
        tmp_path,
        **{
            "/repos/o/r": {"archived": True, "fork": True, "stargazers_count": 0, "pushed_at": "2023-01-01T00:00:00Z"},
            "/repos/o/r/commits?per_page=1": [{"commit": {"committer": {"date": "2023-01-01T00:00:00Z"}}}],
            "/repos/o/r/contributors?per_page=100": [{}],
            "/repos/o/r/releases?per_page=1": [],
            "/repos/o/r/tags?per_page=1": [],
            "/users/o": {"type": "User", "created_at": "2026-11-20T00:00:00Z"},
        },
    )
    assert {"HEALTH001", "HEALTH002", "HEALTH003", "HEALTH004", "HEALTH005", "HEALTH006"} <= got
    assert [f.severity for f in r.findings if f.rule_id == "HEALTH002"] == [Severity.MEDIUM]


def test_staleness_and_age_boundaries(tmp_path):
    # 400 days: LOW. 100-day-old account: LOW. Both just under the MEDIUM line.
    r, _ = health_ids(
        tmp_path,
        **{
            "/repos/o/r/commits?per_page=1": [{"commit": {"committer": {"date": "2025-10-28T00:00:00Z"}}}],
            "/users/o": {"type": "User", "created_at": "2026-08-24T00:00:00Z"},
        },
    )
    sev = {f.rule_id: f.severity for f in r.findings if f.rule_id.startswith("HEALTH")}
    assert sev == {"HEALTH002": Severity.LOW, "HEALTH003": Severity.LOW}


def test_ha_min_newer_than_current_is_flagged_but_older_is_not(tmp_path):
    hacs = {"content": _b64.b64encode(b'{"homeassistant": "2027.1.0"}').decode()}
    _, got = health_ids(tmp_path, **{"/repos/o/r/contents/hacs.json": hacs})
    assert "HEALTH007" in got
    _, got = health_ids(tmp_path / "b")  # fixture default: 2024.1.0 < 2026.11.3
    assert "HEALTH007" not in got


def test_github_failure_and_missing_repo_are_reported(tmp_path):
    def down(url):
        raise OSError("HTTP 403 rate limit")

    r = scan(make(tmp_path), github_repo="o/r", github_fetch=down, now=NOW)
    assert "HEALTH000" in ids(r) and r.score == 0
    r2, got = health_ids(tmp_path / "b", **{"/repos/o/r": None})
    assert "HEALTH000" in got and r2.score == 5  # a repo that does not exist is MEDIUM


def test_bad_repo_string_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        scan(make(tmp_path), github_repo="../../etc/passwd", github_fetch=gh(), now=NOW)


# Hostile content must give findings, never an exception: an exception is an audit that silently did not happen.

def write_manifest(tmp_path, raw):
    d = tmp_path / "custom_components" / "demo"
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(raw)
    (d / "__init__.py").write_text("")
    return tmp_path


def no_vulns(payload):
    return {"results": [{} for _ in payload["queries"]]}


def test_manifest_that_is_not_an_object_is_unreadable(tmp_path):
    r = scan(write_manifest(tmp_path, "[1, 2]"), online=True, osv_fetch=no_vulns)
    assert {f.rule_id: f.severity for f in r.findings if f.rule_id.startswith("MAN")} == {"MAN002": Severity.HIGH}


@pytest.mark.parametrize("requirements", [None, "foo==1.0", [1], [{"name": "foo"}], ["foo==1.0", None]])
def test_mistyped_requirements_are_unreadable(tmp_path, requirements):
    r = scan(make(tmp_path, {"requirements": requirements}), online=True, osv_fetch=no_vulns)
    found = [f for f in r.findings if f.rule_id == "MAN002"]
    assert len(found) == 1 and found[0].severity == Severity.HIGH and "requirements" in found[0].message


@pytest.mark.parametrize("code, rule", [
    # Deep enough to pass the parser, deep enough to defeat a recursive walk of the tree.
    ("eval(" + "+".join(["1"] * 500) + ")\n", "CODE001"),
    ("x = open(" + "+".join(["a"] * 2000) + ", 'w')\n", None),
    ("x = a" + ".b" * 2000 + "()\n", None),
    # Too deep for the parser on a small stack. Python 3.14 measures the real C stack: this fails to parse
    # on Windows (1 MB) and parses on Linux (8 MB). Either way the audit finishes; the next test pins CODE000.
    ("x = " + "+".join(["1"] * 100_000) + "\n", None),
])
def test_deeply_nested_code_is_still_analysed(tmp_path, code, rule):
    r = scan(make(tmp_path, code=code))
    if rule:
        assert rule in ids(r)
    assert "CODE099" not in ids(r)


@pytest.mark.parametrize("error", [RecursionError("maximum recursion depth exceeded"), MemoryError()])
def test_code_too_deep_for_the_parser_is_reported(tmp_path, monkeypatch, error):
    """Whatever stack the platform gives the parser, giving up on a file is reported, never a crash nor silence."""
    import ast

    from ha_customs.rules import code as code_rules

    class GivingUpAst:  # only the scanner's view of ast: pytest needs the real one to report a failure
        def __getattr__(self, name):
            return getattr(ast, name)

        @staticmethod
        def parse(*args, **kwargs):
            raise error

    monkeypatch.setattr(code_rules, "ast", GivingUpAst())
    r = scan(make(tmp_path, code="x = 1\n"))
    assert "CODE000" in ids(r) and "CODE099" not in ids(r)


def test_oversized_source_is_declared_not_read(tmp_path, monkeypatch):
    from ha_customs.rules import code as code_rules

    monkeypatch.setattr(code_rules, "MAX_SOURCE_BYTES", 10)
    r = scan(make(tmp_path, code="import os\nos.system('id')\n"))
    found = [f for f in r.findings if f.rule_id == "CODE099"]
    assert len(found) == 1 and "too large" in found[0].message and "CODE010" not in ids(r)


def test_link_out_of_the_integration_is_declared_not_read(tmp_path):
    outside = tmp_path / "secrets.yaml"
    outside.write_text("password: hunter2\n")
    root = make(tmp_path / "repo")
    integ = root / "custom_components" / "demo"
    inside = integ / "helpers.py"
    inside.write_text("import os\nos.system('id')\n")
    try:
        (integ / "evil.py").symlink_to(outside)
        (integ / "alias.py").symlink_to(inside)
    except OSError:
        pytest.skip("this system cannot create symbolic links")
    r = scan(root)
    out = [f for f in r.findings if f.rule_id == "CODE099"]
    assert [f.file.replace("\\", "/").rsplit("/", 1)[1] for f in out] == ["evil.py"]
    assert "outside the integration" in out[0].message and "hunter2" not in str(r.to_dict())
    assert sum(1 for f in r.findings if f.rule_id == "CODE010") == 2  # a link inside is read like its target


@pytest.mark.parametrize("name", ["helper.so", "sub/helper.cpython-313-x86_64-linux-gnu.so", "helper.pyd", "helper.pyc"])
def test_compiled_module_python_can_import_is_high(tmp_path, name):
    d = make(tmp_path) / "custom_components" / "demo"
    (d / name).parent.mkdir(exist_ok=True)
    (d / name).write_bytes(b"\x7fELF\0")
    found = [(f.rule_id, f.severity) for f in scan(tmp_path).findings if f.rule_id == "CODE070"]
    assert found == [("CODE070", Severity.HIGH)]


def test_bytecode_cache_written_by_home_assistant_is_not_reported(tmp_path):
    d = make(tmp_path) / "custom_components" / "demo"
    (d / "__pycache__").mkdir()
    (d / "__pycache__" / "__init__.cpython-313.pyc").write_bytes(b"\0" * 16)
    assert "CODE070" not in ids(scan(tmp_path))


@pytest.mark.parametrize("literal", ["HASSIO_TOKEN", ".cloud/production_auth.json", ".cloud"])
def test_home_assistant_credentials_are_sensitive(tmp_path, literal):
    report = scan(make(tmp_path, code=f"x = {literal!r}\n"))
    assert [(f.rule_id, f.severity) for f in report.findings] == [("CODE030", Severity.HIGH)]


@pytest.mark.parametrize("literal", ["https://example.com/.cloud/x", "file.cloud", "SUPERVISOR_TOKEN is missing"])
def test_lookalikes_of_credentials_are_not_sensitive(tmp_path, literal):
    assert "CODE030" not in ids(scan(make(tmp_path, code=f"x = {literal!r}\n")))


@pytest.mark.parametrize("literal", ["oauth_provider", "cfg.oauth_provider.verify_token", "my_oauth_providers"])
def test_an_oauth_provider_is_not_home_assistants_auth_provider(tmp_path, literal):
    # ha-mcp keeps its own OAuth provider under this key: nine HIGH findings for nothing.
    assert "CODE030" not in ids(scan(make(tmp_path, code=f"x = {literal!r}\n")))


@pytest.mark.parametrize("literal", ["auth_provider", "auth_provider.homeassistant", "/config/auth_provider.homeassistant",
                                     "config/auth_provider/homeassistant/create", "oauth_provider,auth_provider",
                                     ".storage/auth_provider.homeassistant"])
def test_home_assistants_auth_provider_is_still_reported(tmp_path, literal):
    report = scan(make(tmp_path, code=f"x = {literal!r}\n"))
    assert "references sensitive HA path/data 'auth_provider'" in [f.message for f in report.findings]


@pytest.mark.parametrize("method", ["async_create_refresh_token", "async_create_access_token",
                                    "async_create_system_user"])
def test_minting_credentials_is_reported(tmp_path, method):
    report = scan(make(tmp_path, code=f"async def f(self, u):\n    await self.hass.auth.{method}(u)\n"))
    assert [(f.rule_id, f.severity) for f in report.findings] == [("CODE031", Severity.MEDIUM)]


def test_reading_users_is_not_minting(tmp_path):
    assert ids(scan(make(tmp_path, code="async def f(hass):\n    await hass.auth.async_get_users()\n"))) == set()


@pytest.mark.parametrize("code", [
    "import socket\ns = socket.socket()\n",
    "import socket\ns = socket.create_connection(('h', 1))\n",
    "import asyncio\nasync def f():\n    await asyncio.open_connection('h', 1)\n",
])
def test_raw_socket_is_recorded_not_scored(tmp_path, code):
    report = scan(make(tmp_path, code=code))
    assert [(f.rule_id, f.severity) for f in report.findings] == [("NET020", Severity.INFO)]
    assert report.score == 0


@pytest.mark.parametrize("code", [
    "async def f(hass):\n    await hass.http.async_register_static_paths([])\n",
    "def f(hass):\n    hass.http.register_static_path('/x', 'p')\n",
    "from homeassistant.components.frontend import add_extra_js_url\ndef f(hass):\n    add_extra_js_url(hass, '/x')\n",
    ("from homeassistant.components import panel_custom\nasync def f(hass):\n"
     "    await panel_custom.async_register_panel(hass, 'x', 'y')\n"),
])
def test_serving_the_browser_is_recorded_not_scored(tmp_path, code):
    report = scan(make(tmp_path, code=code))
    assert [(f.rule_id, f.severity) for f in report.findings] == [("CODE090", Severity.INFO)]


def bidi(tmp_path, source):
    root = make(tmp_path)
    (root / "custom_components" / "demo" / "__init__.py").write_bytes(source.encode())
    return [f for f in scan(root).findings if f.rule_id == "CODE100"]


@pytest.mark.parametrize("point", [*range(0x202A, 0x202F), *range(0x2066, 0x206A)])
def test_bidirectional_control_is_flagged(tmp_path, point):
    found = bidi(tmp_path, f"x = 1\ny = 2  # a{chr(point)}b\n")
    assert [(f.severity, f.line) for f in found] == [(Severity.MEDIUM, 2)]
    assert f"U+{point:04X}" in found[0].message


def test_bidirectional_controls_count_once_per_file_and_are_shown_escaped(tmp_path):
    [found] = bidi(tmp_path, "a = '\u202e'\nb = 2\nc = '\u2066\u202e'\n")
    assert found.line == 1
    assert "U+202E, U+2066" in found.message
    # The evidence must not reorder the report that quotes it.
    assert found.snippet == "a = '\\u202e'\nc = '\\u2066\\u202e'"


def test_bidirectional_control_in_a_file_that_does_not_parse(tmp_path):
    assert len(bidi(tmp_path, "def (\n# \u202e\n")) == 1


def test_bidirectional_control_line_number_is_python_s(tmp_path):
    # A form feed and U+2028 end a line for str.splitlines, not for Python.
    assert bidi(tmp_path, "x = 1\r\n\x0c\ny = '\u2028'\n# \u202e\n")[0].line == 4


@pytest.mark.parametrize("source", [
    "x = 'שלום עולם'\n",  # right-to-left text needs no control character
    "x = '\\u202e'\n",  # written as an escape: it reads as what it is
    "x = 'a\u200fb'\n",  # a mark, not an override: it reorders no code
])
def test_ordinary_right_to_left_text_is_not_flagged(tmp_path, source):
    assert bidi(tmp_path, source) == []


def write_init(tmp_path, raw: bytes):
    root = make(tmp_path)
    (root / "custom_components" / "demo" / "__init__.py").write_bytes(raw)
    return root


def test_code_hidden_by_an_encoding_cookie_is_read(tmp_path):
    import ast

    # Python decodes a file as its cookie says: here the escape in the comment is a line break, and what
    # follows it is code. The premise, parsed and never run:
    raw = b"# coding: raw_unicode_escape\nimport os\nx = 1  # \\u000aos.system('id')\n"
    assert "system" in ast.dump(ast.parse(raw))
    r = scan(write_init(tmp_path, raw))
    assert {"CODE010", "CODE101"} <= ids(r)
    assert next(f for f in r.findings if f.rule_id == "CODE101").severity == Severity.HIGH


def test_source_in_a_declared_legacy_encoding_is_read(tmp_path):
    raw = "# -*- coding: latin-1 -*-\nimport os\nname = 'caf\u00e9'\nos.system('id')\n".encode("latin-1")
    r = scan(write_init(tmp_path, raw))
    assert "CODE010" in ids(r) and not {"CODE099", "CODE101"} & ids(r)


def test_utf8_with_a_bom_and_a_cookie_is_ordinary(tmp_path):
    raw = b"\xef\xbb\xbf# coding: utf-8\nname = 'caf\xc3\xa9'\n"
    assert scan(write_init(tmp_path, raw)).score == 0


def test_escape_codec_that_changes_nothing_is_not_flagged(tmp_path):
    raw = b"# coding: raw_unicode_escape\nx = 1\n"
    assert "CODE101" not in ids(scan(write_init(tmp_path, raw)))


@pytest.mark.parametrize("raw", [
    b"# coding: no-such-codec\nimport os\nos.system('id')\n",  # Python refuses it as well
    b"import os\nname = 'caf\xe9'\n",  # not UTF-8 and no cookie
])
def test_source_that_cannot_be_decoded_is_declared_not_read(tmp_path, raw):
    assert "CODE099" in ids(scan(write_init(tmp_path, raw)))


def test_oversized_source_alone_reaches_the_repair_threshold(tmp_path, monkeypatch):
    from ha_customs.rules import code as code_rules

    monkeypatch.setattr(code_rules, "MAX_SOURCE_BYTES", 10)
    r = scan(make(tmp_path, code="import os\nos.system('id')\n"))
    # Python runs a file of any size: one the audit skipped must not weigh less than what it may hold.
    assert next(f for f in r.findings if f.rule_id == "CODE099").severity == Severity.HIGH


@pytest.mark.parametrize("code", [
    "import subprocess\nsubprocess.run(['ls'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)\n",
    "import subprocess\ntry:\n    pass\nexcept subprocess.CalledProcessError:\n    pass\n",
    "import re\ndef f(compile, pattern):\n    return g(compile, re.compile(pattern))\n",
])
def test_ordinary_arguments_are_not_taken_for_dangerous_callables(tmp_path, code):
    r = scan(make(tmp_path, code=code))
    assert len([f for f in r.findings if f.rule_id.startswith("CODE0")]) == code.count("subprocess.run(")
