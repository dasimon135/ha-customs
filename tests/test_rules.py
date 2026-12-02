import json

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
