"""Coverage: what the audit read and what it could not. The answer to "a low score is not a guarantee"."""

import pytest
from test_diff import BASE, Repo
from test_release import HACS, HONEST, INIT, make_zip, run_diff

from ha_customs import Report, scan
from ha_customs.diff import diff

MANIFEST = ('{"domain": "demo", "name": "Demo", "version": "1", "codeowners": ["@a"], "documentation": "https://x", '
            '"iot_class": "local_polling", "requirements": ["foo==1"]}')


def integration(tmp_path, files):
    d = tmp_path / "custom_components" / "demo"
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(MANIFEST)
    for name, content in {"__init__.py": "X = 1\n", **files}.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(content if isinstance(content, bytes) else content.encode())
    return tmp_path


def no_vulns(payload):
    return {"results": [{} for _ in payload["queries"]]}


def down(payload):
    raise OSError("network unreachable")


def test_an_integration_read_in_full(tmp_path):
    out = scan(integration(tmp_path, {"sensor.py": "Y = 2\n"})).to_dict()["coverage"]
    assert out == {"complete": True, "python_read": 2, "not_read": [], "javascript": 0, "binaries": 0,
                   "release_zip": None, "dependencies_checked": False}


def test_what_was_not_read_is_named(tmp_path):
    files = {"broken.py": "def (:\n", "lib.so": b"\x7fELF\0", "www/card.js": "x", "tools/setup.sh": "rm -rf /",
             "__pycache__/__init__.cpython-313.pyc": b"\0" * 16}
    out = scan(integration(tmp_path, files)).to_dict()["coverage"]
    assert out["complete"] is False
    assert out["python_read"] == 1  # __init__.py; broken.py did not parse
    assert out["not_read"] == ["custom_components/demo/broken.py", "custom_components/demo/lib.so"]
    assert (out["javascript"], out["binaries"]) == (1, 1)  # bytecode Home Assistant writes is not counted


def test_an_executable_without_a_telling_name_is_still_a_binary(tmp_path):
    out = scan(integration(tmp_path, {"helper": b"\x7fELF\x02\x01\0\0"})).to_dict()["coverage"]
    assert out["binaries"] == 1 and out["complete"] is False


@pytest.mark.parametrize(("fetch", "checked"), [(no_vulns, True), (down, False)])
def test_dependencies_are_checked_only_when_the_lookup_answered(tmp_path, fetch, checked):
    report = scan(integration(tmp_path, {}), online=True, osv_fetch=fetch)
    assert report.to_dict()["coverage"]["dependencies_checked"] is checked


def test_a_report_not_built_from_files_has_no_coverage():
    assert Report("o/r v1", [], kind="release").to_dict()["coverage"] is None


@pytest.fixture
def repo(tmp_path):
    r = Repo(tmp_path / "r")
    r.release("v1", {BASE + "__init__.py": "X = 1\n", BASE + "sensor.py": "Y = 1\n"}, manifest={})
    return r


def test_diff_coverage_is_about_what_changed(repo):
    repo.release("v2", {BASE + "sensor.py": "Y = 2\n"})
    out = repo.diff().to_dict()["coverage"]
    assert out == {"complete": True, "python_read": 1, "not_read": [], "javascript": 0, "binaries": 0,
                   "release_zip": None, "dependencies_checked": False}


def test_diff_coverage_names_what_changed_unread(repo):
    repo.release("v2", {BASE + "www/card.js": "x", BASE + "broken.py": "def (:\n", BASE + "helper.so": b"\x7fELF\0"})
    out = repo.diff().to_dict()["coverage"]
    assert out["complete"] is False and out["javascript"] == 1 and out["python_read"] == 0
    assert out["not_read"] == [BASE + "broken.py", BASE + "helper.so"]


def test_an_unparsable_file_that_did_not_change_is_not_news(repo):
    repo.release("v2", {BASE + "broken.py": "def (:\n"})
    repo.release("v3", {BASE + "sensor.py": "Y = 3\n"})
    assert diff(str(repo.path), "v2", "v3").to_dict()["coverage"]["complete"] is True


@pytest.fixture
def zip_repo(tmp_path):
    r = Repo(tmp_path / "z")
    r.release("v1", {BASE + "__init__.py": INIT, "hacs.json": HACS}, manifest={})
    r.release("v2")
    return r


def test_release_zip_compared(zip_repo):
    out = run_diff(zip_repo, {"v1": make_zip(HONEST), "v2": make_zip(HONEST)}).to_dict()["coverage"]
    assert out["release_zip"] is True and out["complete"] is True


def test_release_zip_not_compared_leaves_the_audit_incomplete(zip_repo):
    out = run_diff(zip_repo, {"v1": make_zip(HONEST)}).to_dict()["coverage"]  # v2 has no asset
    assert out["release_zip"] is False and out["complete"] is False
    assert zip_repo.diff().to_dict()["coverage"]["release_zip"] is False  # no GitHub: not compared either
