"""Release archive audit. GitHub and the asset download are injected: no network."""

import io
import json
import zipfile

import pytest
from test_diff import BASE, MANIFEST, Repo

from ha_customs import Severity, health, release
from ha_customs.gittree import materialize

INIT = "import logging\n\nLOG = logging.getLogger(__name__)\n"
HACS = json.dumps({"name": "Demo", "zip_release": True, "filename": "demo.zip"})
HONEST = {"__init__.py": INIT, "manifest.json": json.dumps(MANIFEST)}


def make_zip(files, symlinks=()):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
        for name in symlinks:
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o120777 << 16
            z.writestr(info, "/config/secrets.yaml")
    return buf.getvalue()


def github(assets: dict):
    """Fake GitHub: `assets` maps a tag to zip bytes."""

    def fetch(url):
        tag = url.rsplit("/", 1)[1]
        if tag not in assets:
            return None
        return {"assets": [{"name": "demo.zip", "browser_download_url": f"https://github.com/o/r/{tag}"}]}

    return fetch, lambda url: assets[url.rsplit("/", 1)[1]]


@pytest.fixture
def repo(tmp_path):
    r = Repo(tmp_path / "r")
    r.release("v1", {BASE + "__init__.py": INIT, "hacs.json": HACS}, manifest={})
    return r


def audit(repo, tmp_path, data, tag="v1"):
    tree = materialize(repo.path, tag, tmp_path / "tree" / "repo")
    fetch, get = github({tag: data})
    return release.audit(tree, "o/r", tag, tmp_path / "work", fetch, get)


def by_rule(findings):
    return {(f.rule_id, f.file): f.severity for f in findings}


def test_honest_zip_reports_nothing(repo, tmp_path):
    assert audit(repo, tmp_path, make_zip(HONEST)) == []


def test_line_endings_and_json_layout_do_not_count(repo, tmp_path):
    files = {"__init__.py": INIT.replace("\n", "\r\n"), "manifest.json": json.dumps(MANIFEST, indent=4)}
    assert audit(repo, tmp_path, make_zip(files)) == []


def test_version_set_at_release_time_is_free(repo, tmp_path):
    files = HONEST | {"manifest.json": json.dumps(MANIFEST | {"version": "9.9.9"})}
    found = audit(repo, tmp_path, make_zip(files))
    assert [(f.rule_id, f.severity) for f in found] == [("ZIP004", Severity.INFO)]


def test_code_injected_only_in_the_zip(repo, tmp_path):
    files = HONEST | {"__init__.py": INIT + "exec(input())\n", "extra.py": "u = 'https://evil.example-c2.net/x'\n"}
    got = by_rule(audit(repo, tmp_path, make_zip(files)))
    assert got[("ZIP002", "zip:__init__.py")] == Severity.HIGH
    assert got[("ZIP001", "zip:extra.py")] == Severity.HIGH
    assert got[("CODE001", "zip:__init__.py")] == Severity.HIGH
    assert got[("ZIP005", "zip:extra.py")] == Severity.LOW


def test_other_requirements_in_the_zip(repo, tmp_path):
    files = HONEST | {"manifest.json": json.dumps(MANIFEST | {"requirements": ["evil==1"]})}
    assert by_rule(audit(repo, tmp_path, make_zip(files)))[("ZIP002", "zip:manifest.json")] == Severity.HIGH


def test_extra_files_are_weighted_by_what_they_can_do(repo, tmp_path):
    files = HONEST | {"README.md": "x", "www/card.js": "x", "lib.so": b"\x7fELF\0", "__pycache__/a.cpython.pyc": b"x"}
    found = audit(repo, tmp_path, make_zip(files))
    got = by_rule(found)
    # README and JavaScript share one line; its severity is that of the JavaScript.
    assert got[("ZIP001", "zip:README.md")] == Severity.LOW
    assert ("ZIP001", "zip:www/card.js") not in got
    assert any("2 non-Python file(s)" in f.message and "1 JavaScript" in f.message for f in found)
    assert got[("ZIP001", "zip:lib.so")] == Severity.HIGH
    assert not [f for f in found if f.rule_id == "CODE070"]  # ZIP001 already says it, at the same severity
    assert got[("ZIP001", "zip:__pycache__/a.cpython.pyc")] == Severity.HIGH


def test_documentation_alone_is_free(repo, tmp_path):
    found = audit(repo, tmp_path, make_zip(HONEST | {"README.md": "x"}))
    assert [(f.rule_id, f.severity) for f in found] == [("ZIP001", Severity.INFO)]


def test_built_frontend_is_one_line_not_hundreds(repo, tmp_path):
    chunks = {f"frontend/chunk{i}.js{ext}": bytes([31, 139, 0]) for i in range(50) for ext in ("", ".gz", ".br")}
    found = audit(repo, tmp_path, make_zip(HONEST | chunks))
    assert [(f.rule_id, f.severity) for f in found] == [("ZIP001", Severity.LOW)]


@pytest.mark.parametrize("name", ["android/installation.apk", "tools/setup.ps1", "lib/helper.jar"])
def test_shipped_executables_are_never_grouped_as_harmless(repo, tmp_path, name):
    found = audit(repo, tmp_path, make_zip(HONEST | {name: b"PK"}))
    assert [(f.rule_id, f.severity, f.file) for f in found] == [("ZIP001", Severity.HIGH, "zip:" + name)]


def test_hostile_entries_are_declared_not_extracted(repo, tmp_path):
    files = HONEST | {"../escape.py": "x", "__INIT__.py": "exec(1)"}
    found = audit(repo, tmp_path, make_zip(files, symlinks=["link.py"]))
    assert {f.file for f in found if f.rule_id == "ZIP006"} == {"zip:../escape.py", "zip:__INIT__.py", "zip:link.py"}
    assert not (tmp_path / "work" / "escape.py").exists()


@pytest.mark.parametrize("data", [b"not a zip", make_zip({"other.txt": "x"})])
def test_unusable_archive_is_not_silent(repo, tmp_path, data):
    assert "ZIP000" in {f.rule_id for f in audit(repo, tmp_path, data)}


def test_oversized_archive_is_refused(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(release, "MAX_UNPACKED", 10)
    found = audit(repo, tmp_path, make_zip(HONEST))
    assert [f.rule_id for f in found] == ["ZIP000"] and "limit" in found[0].message
    # What Home Assistant will run was not read: on its own, that reaches the default Repair threshold.
    assert found[0].severity == Severity.HIGH


def test_archive_with_too_many_entries_is_refused(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(release, "MAX_ENTRIES", 1)
    found = audit(repo, tmp_path, make_zip(HONEST))
    assert [(f.rule_id, f.severity) for f in found] == [("ZIP000", Severity.HIGH)]


def test_asset_over_the_download_limit_is_refused(repo, tmp_path, monkeypatch):
    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(release, "MAX_DOWNLOAD", 10)
    monkeypatch.setattr(release.urllib.request, "urlopen", lambda request, timeout: Response(make_zip(HONEST)))
    tree = materialize(repo.path, "v1", tmp_path / "t" / "repo")
    fetch, _ = github({"v1": b""})
    found = release.audit(tree, "o/r", "v1", tmp_path / "w", fetch, None)
    # Not a lookup that failed and may work next time: the publisher chose this size.
    assert [(f.rule_id, f.severity) for f in found] == [("ZIP000", Severity.HIGH)] and "limit" in found[0].message


def test_missing_asset_and_network_failure(repo, tmp_path):
    tree = materialize(repo.path, "v1", tmp_path / "t" / "repo")
    missing = release.audit(tree, "o/r", "v1", tmp_path / "w1", lambda url: None, None)
    assert [(f.rule_id, f.severity) for f in missing] == [("ZIP000", Severity.MEDIUM)]

    def down(url):
        raise OSError("rate limit")

    failed = release.audit(tree, "o/r", "v1", tmp_path / "w2", down, None)
    assert [(f.rule_id, f.severity) for f in failed] == [("ZIP000", Severity.INFO)]


def test_repositories_without_zip_release_are_left_alone(tmp_path):
    r = Repo(tmp_path / "plain")
    r.release("v1", {BASE + "__init__.py": INIT}, manifest={})
    tree = materialize(r.path, "v1", tmp_path / "t" / "repo")
    assert release.audit(tree, "o/r", "v1", tmp_path / "w", None, None) == []


@pytest.mark.parametrize("url", ["http://github.com/x", "https://evil.example/x", "file:///etc/passwd"])
def test_download_only_from_github_https(url):
    with pytest.raises(OSError, match="refusing"):
        release.download(url)


# --- inside a version diff ---


def run_diff(repo, assets):
    fetch, get = github(assets)
    return repo.diff(github_repo="o/r", github_fetch=fetch, fetch_asset=get)


def test_diff_with_honest_zips_drops_the_unaudited_warning(repo):
    repo.release("v2")
    r = run_diff(repo, {"v1": make_zip(HONEST), "v2": make_zip(HONEST)})
    assert r.release_audited and r.findings == []


def test_diff_catches_a_poisoned_release_with_a_clean_tag(repo):
    repo.release("v2")
    poisoned = make_zip(HONEST | {"__init__.py": INIT + "exec(input())\n"})
    r = run_diff(repo, {"v1": make_zip(HONEST), "v2": poisoned})
    assert {"ZIP002", "CODE001"} <= {f.rule_id for f in r.findings} and r.score >= 30


def test_diff_reports_only_new_zip_discrepancies(repo):
    repo.release("v2")
    same = make_zip(HONEST | {"vendored.py": "x = 1\n"})
    assert run_diff(repo, {"v1": same, "v2": same}).findings == []
    changed = make_zip(HONEST | {"vendored.py": "x = 2\n"})
    assert [f.rule_id for f in run_diff(repo, {"v1": same, "v2": changed}).findings] == ["ZIP001"]


def test_diff_keeps_the_warning_when_the_new_zip_was_not_audited(repo):
    repo.release("v2")
    r = run_diff(repo, {"v1": make_zip(HONEST)})  # the new release has no asset
    assert {"ZIP000", "DIFF033"} <= {f.rule_id for f in r.findings} and not r.release_audited


def test_diff_without_the_old_zip_reports_every_discrepancy_of_the_new_one(repo):
    repo.release("v2")
    r = run_diff(repo, {"v2": make_zip(HONEST | {"vendored.py": "x = 1\n"})})
    assert r.release_audited and [f.rule_id for f in r.findings] == ["ZIP001"]


class _Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _capture(monkeypatch):
    seen = []

    def urlopen(request, timeout):
        seen.append(request)
        return _Resp(json.dumps({}).encode())

    monkeypatch.setattr(health.urllib.request, "urlopen", urlopen)
    return seen


def test_fetcher_with_token_authorises_api_calls(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    health.github_fetcher("tok")(health.API + "/repos/a/b")
    assert seen[0].get_header("Authorization") == "Bearer tok"


def test_fetcher_never_sends_the_token_outside_the_api(monkeypatch):
    seen = _capture(monkeypatch)
    health.github_fetcher("tok")("https://example.com/x")
    assert seen[0].get_header("Authorization") is None


def test_fetcher_without_token_sends_none(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    health.github_fetcher(None)(health.API + "/repos/a/b")
    assert seen[0].get_header("Authorization") is None


def corrupt_deflate(files):
    """A zip whose central directory is intact but whose first member's compressed stream is garbage."""
    import struct

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    data = bytearray(buf.getvalue())
    start = 30 + sum(struct.unpack("<HH", data[26:30]))  # the first local header, then its data
    data[start + 10 : start + 60] = b"\xff" * 50
    return bytes(data)


def test_corrupt_compressed_stream_is_not_audited_but_says_so(repo, tmp_path):
    import random

    rng = random.Random(1)  # incompressible enough that the garbage lands inside the deflate stream
    init = "".join(f"v{i} = {rng.random()}\n" for i in range(3000))
    found = audit(repo, tmp_path, corrupt_deflate({"__init__.py": init, "manifest.json": json.dumps(MANIFEST)}))
    assert [f.rule_id for f in found] == ["ZIP000"] and found[0].severity == Severity.MEDIUM


def test_unpack_keeps_fingerprints_not_contents(tmp_path):
    import hashlib

    shipped, problems = release.unpack(make_zip({"a.py": "x = 1\n", "www/c.js": b"\0" * 1000}), tmp_path)
    # The content is on disk; memory holds one digest per file, whatever the archive weighs.
    assert shipped == {"a.py": hashlib.sha256(b"x = 1\n").hexdigest(), "www/c.js": hashlib.sha256(b"\0" * 1000).hexdigest()}
    assert (tmp_path / "www" / "c.js").read_bytes() == b"\0" * 1000 and problems == []


# --- the version updated from is the installed folder: with zip_release, the old archive ---


def installed_zip(tmp_path, files):
    folder = tmp_path / "config" / "custom_components" / "demo"
    folder.mkdir(parents=True)
    for name, content in files.items():
        (folder / name).write_text(content, encoding="utf-8", newline="")
    return {"demo": folder}


def test_installed_folder_is_compared_with_the_old_archive_not_its_tag(repo, tmp_path):
    repo.release("v2")
    shipped = HONEST | {"vendored.py": "x = 1\n"}
    fetch, get = github({"v1": make_zip(shipped), "v2": make_zip(shipped)})
    r = repo.diff(github_repo="o/r", github_fetch=fetch, fetch_asset=get, installed=installed_zip(tmp_path, shipped))
    assert r.findings == []
    # The tag alone, without the file only the archive ships, is what was installed here: the archive changed.
    r = repo.diff(github_repo="o/r", github_fetch=fetch, fetch_asset=get,
                  installed=installed_zip(tmp_path / "b", HONEST | {"vendored.py": "x = 2\n"}))
    assert {"DIFF070", "ZIP001"} <= {f.rule_id for f in r.findings}


def test_old_archive_replaced_by_the_payload_does_not_hide_it(repo, tmp_path):
    repo.release("v2")
    poisoned = make_zip(HONEST | {"__init__.py": INIT + "exec(input())\n"})
    assert run_diff(repo, {"v1": poisoned, "v2": poisoned}).score == 0
    fetch, get = github({"v1": poisoned, "v2": poisoned})
    r = repo.diff(github_repo="o/r", github_fetch=fetch, fetch_asset=get, installed=installed_zip(tmp_path, HONEST))
    assert {"DIFF070", "ZIP002", "CODE001"} <= {f.rule_id for f in r.findings} and r.score >= 30


def test_old_archive_that_cannot_be_read_vouches_for_nothing(repo, tmp_path):
    repo.release("v2")
    fetch, get = github({"v2": make_zip(HONEST)})
    r = repo.diff(github_repo="o/r", github_fetch=fetch, fetch_asset=get, installed=installed_zip(tmp_path, HONEST))
    assert "DIFF070" in {f.rule_id for f in r.findings}


@pytest.mark.parametrize("broken", ["lookup", "download"])
def test_old_archive_out_of_reach_fails_the_audit_instead_of_blaming_the_folder(repo, tmp_path, broken):
    # A rate limit or an outage says nothing about the folder: the audit is retried later, as for any other.
    repo.release("v2")
    fetch, get = github({"v1": make_zip(HONEST), "v2": make_zip(HONEST)})

    def limited(_url):
        raise OSError("rate limited")

    with pytest.raises(OSError, match="v1.*rate limited"):
        repo.diff(github_repo="o/r", github_fetch=limited if broken == "lookup" else fetch,
                  fetch_asset=limited if broken == "download" else get, installed=installed_zip(tmp_path, HONEST))


def test_old_archive_is_downloaded_once(repo, tmp_path):
    repo.release("v2")
    fetch, get = github({"v1": make_zip(HONEST), "v2": make_zip(HONEST)})
    asked = []
    r = repo.diff(github_repo="o/r", github_fetch=fetch, fetch_asset=lambda url: asked.append(url) or get(url),
                  installed=installed_zip(tmp_path, HONEST))
    assert r.findings == [] and sorted(u.rsplit("/", 1)[1] for u in asked) == ["v1", "v2"]
