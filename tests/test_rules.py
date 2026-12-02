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
    code = "p = 'secrets.yaml'\nu = 'http://203.0.113.5/x'\n"
    r = scan(make(tmp_path, code=code))
    assert {"CODE030", "NET001"} <= ids(r)


def test_missing_manifest(tmp_path):
    d = tmp_path / "custom_components" / "demo"
    d.mkdir(parents=True)
    assert "MAN001" in ids(scan(tmp_path))
