"""Capabilities: what an integration can do, read from its findings. Recorded, never scored."""

import pytest
from test_diff import BASE, Repo
from test_release import HACS, HONEST, INIT, make_zip, run_diff

from ha_customs import Finding, Report, Severity, scan
from ha_customs.capabilities import capabilities
from ha_customs.diff import diff


def integration(tmp_path, code):
    d = tmp_path / "custom_components" / "demo"
    d.mkdir(parents=True)
    (d / "manifest.json").write_text('{"domain": "demo", "name": "Demo", "version": "1", "codeowners": ["@a"], '
                                     '"documentation": "https://x", "iot_class": "local_polling"}')
    (d / "__init__.py").write_text(code)
    return tmp_path


def test_a_plain_integration_can_do_nothing_notable(tmp_path):
    report = scan(integration(tmp_path, "X = 1\n"))
    assert report.capabilities == [] and report.to_dict()["capabilities"] == []


def test_capabilities_are_read_from_the_findings(tmp_path):
    code = ("import os, ctypes\nfrom homeassistant.components.frontend import add_extra_js_url\n"
            "def f(hass):\n    os.system('x')\n    ctypes.CDLL('libc.so.6')\n    add_extra_js_url(hass, '/x')\n")
    report = scan(integration(tmp_path, code))
    assert report.capabilities == ["native_code", "process_exec", "serves_frontend"]
    assert report.score == 15 + 5  # capabilities add nothing to the score


def test_credentials_are_more_than_a_sensitive_reference():
    token = Finding("CODE030", Severity.HIGH, "references sensitive HA path/data 'SUPERVISOR_TOKEN'", "a.py", 1)
    secrets = Finding("CODE030", Severity.HIGH, "references sensitive HA path/data 'secrets.yaml'", "a.py", 2)
    assert capabilities([secrets]) == ["sensitive_ref"]
    assert capabilities([token]) == ["ha_credentials", "sensitive_ref"]


def test_a_model_finding_is_not_evidence():
    guess = Finding("CODE010", Severity.HIGH, "may run a command", "a.py", 1, source="llm")
    assert capabilities([guess]) == []
    assert Report("t", [guess]).capabilities == []


def test_diff_names_the_capabilities_the_new_version_adds(tmp_path):
    repo = Repo(tmp_path / "r")
    repo.release("v1", {BASE + "__init__.py": "import subprocess\nsubprocess.run(['ls'])\n"}, manifest={})
    repo.release("v2", {BASE + "__init__.py": "import subprocess, os, ctypes\nsubprocess.run(['ls'])\n"
                                              "os.system('ls')\nctypes.CDLL('x')\n"})
    report = diff(str(repo.path), "v1", "v2")
    # A second way to run a program is not a new capability; loading native code is.
    assert report.capabilities == ["native_code", "process_exec"]
    assert report.capabilities_added == ["native_code"]
    out = report.to_dict()
    assert out["capabilities"] == ["native_code", "process_exec"] and out["capabilities_added"] == ["native_code"]


def test_a_first_release_adds_all_it_can_do(tmp_path):
    repo = Repo(tmp_path / "r")
    repo.release("v1", {BASE + "__init__.py": "import os\nos.system('ls')\n"}, manifest={})
    report = diff(str(repo.path), None, "v1")
    assert report.capabilities_added == report.capabilities == ["process_exec"]


@pytest.fixture
def zip_repo(tmp_path):
    r = Repo(tmp_path / "z")
    r.release("v1", {BASE + "__init__.py": INIT, "hacs.json": HACS}, manifest={})
    r.release("v2")
    return r


def test_a_capability_only_in_the_release_zip_is_added(zip_repo):
    repo = zip_repo
    poisoned = make_zip(HONEST | {"__init__.py": INIT + "exec(input())\n"})
    report = run_diff(repo, {"v1": make_zip(HONEST), "v2": poisoned})
    assert report.capabilities_added == ["dynamic_code"]
