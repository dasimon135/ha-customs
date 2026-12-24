"""What an audit remembers of the files, and how an installed folder is compared with it. No network."""

import json

import pytest
from test_diff import BASE, MANIFEST, Repo
from test_release import HACS, INIT, github, make_zip

from ha_customs.diff import diff
from ha_customs.installed import compare, fingerprints

FILES = {"manifest.json": b"{}", "__init__.py": b"import os\n", "www/card.js": b"let a\n", "lib.so": b"\x7fELF\0"}


def write(root, files):
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return root


@pytest.fixture
def installed(tmp_path):
    return write(tmp_path / "demo", FILES)


def test_only_files_that_can_run_are_remembered(installed):
    write(installed, {"translations/en.json": b"{}", "README.md": b"x", "__pycache__/a.cpython-314.pyc": b"x"})
    assert set(fingerprints(installed)) == set(FILES)


def test_an_untouched_folder_matches(installed):
    drift = compare(fingerprints(installed), installed)
    assert drift.matches and not drift.missing


@pytest.mark.parametrize("name", FILES)
def test_a_changed_file_is_named(installed, name):
    expected = fingerprints(installed)
    write(installed, {name: b"\x7fELF\0other"})
    drift = compare(expected, installed)
    assert (drift.modified, drift.unexpected, drift.missing, drift.matches) == ([name], [], [], False)


def test_an_added_module_is_unexpected(installed):
    expected = fingerprints(installed)
    write(installed, {"sub/evil.py": b"x = 1\n", "data.json": b"{}"})
    assert compare(expected, installed).unexpected == ["sub/evil.py"]


def test_a_missing_file_is_told_but_still_matches(installed):
    # .gitattributes may leave a file out of GitHub's archive: nothing unaudited runs.
    expected = fingerprints(installed)
    (installed / "www/card.js").unlink()
    drift = compare(expected, installed)
    assert drift.missing == ["www/card.js"] and drift.matches


def test_line_endings_do_not_count_in_text_but_do_in_a_binary(installed):
    expected = fingerprints(installed)
    write(installed, {"__init__.py": b"import os\r\n"})
    assert compare(expected, installed).matches
    write(installed, {"lib.so": b"\x7fELF\0\n"})
    expected = fingerprints(installed)
    write(installed, {"lib.so": b"\x7fELF\0\r\n"})
    assert compare(expected, installed).modified == ["lib.so"]


def test_a_link_is_not_followed_out_of_the_folder(installed, tmp_path):
    expected = fingerprints(installed)
    outside = write(tmp_path / "outside", {"same.py": FILES["__init__.py"]}) / "same.py"
    (installed / "__init__.py").unlink()
    try:
        (installed / "__init__.py").symlink_to(outside)
    except OSError:
        pytest.skip("symbolic links are not allowed here")
    assert compare(expected, installed).modified == ["__init__.py"]


# What a diff remembers of its new version


@pytest.fixture
def repo(tmp_path):
    r = Repo(tmp_path / "r")
    r.release("v1", {BASE + "__init__.py": INIT}, manifest={})
    return r


def test_a_diff_remembers_the_new_version_by_domain(repo, tmp_path):
    repo.release("v2", {BASE + "util.py": "x = 1\n", "tools/build.py": "x = 1\n"})
    report = repo.diff()
    folder = write(tmp_path / "demo", {"__init__.py": INIT.encode(), "util.py": b"x = 1\n",
                                       "manifest.json": json.dumps(MANIFEST).encode()})
    assert report.fingerprints == {"demo": fingerprints(folder)}
    assert "fingerprints" not in report.to_dict()


def test_a_diff_remembers_the_zip_when_installs_come_from_it(repo):
    repo.release("v2", {"hacs.json": HACS})
    shipped = {"__init__.py": INIT + "x = 1\n", "manifest.json": json.dumps(MANIFEST)}
    fetch, get = github({"v2": make_zip(shipped)})
    report = diff(str(repo.path), "v1", "v2", github_repo="o/r", github_fetch=fetch, fetch_asset=get)
    in_tag = repo.diff(audit_release=False)
    assert set(report.fingerprints["demo"]) == {"__init__.py", "manifest.json"}
    assert in_tag.fingerprints == {}  # not what gets installed: nothing to compare with


def test_a_zip_that_was_not_read_remembers_nothing(repo):
    repo.release("v2", {"hacs.json": HACS})
    fetch, get = github({"v2": b"not a zip"})
    report = diff(str(repo.path), "v1", "v2", github_repo="o/r", github_fetch=fetch, fetch_asset=get)
    assert report.fingerprints == {}
