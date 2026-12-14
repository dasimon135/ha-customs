"""`ha-customs update`: which release users come from, and the first-release case. No network."""

import json

import pytest
from test_diff import BASE, Repo
from test_output import valid

from ha_customs import release
from ha_customs.cli import main
from ha_customs.diff import diff


def rel(tag, day, prerelease=False, draft=False):
    return {"tag_name": tag, "published_at": None if draft else f"2026-11-{day:02d}T10:00:00Z",
            "prerelease": prerelease, "draft": draft}


LISTING = [  # GitHub's order is not relied upon
    rel("v2.0.0", 20), rel("v2.0.0-beta.2", 15, True), rel("v1.9.0", 1), rel("v2.0.0-beta.1", 10, True),
    rel("v2.1.0-beta.1", 25, True), rel("v3.0.0", 0, draft=True),
]


def previous(tag, listing=LISTING):
    return release.previous("o/r", tag, lambda url: listing)


def test_a_stable_release_comes_from_the_previous_stable_one():
    assert previous("v2.0.0") == "v1.9.0"


def test_a_beta_comes_from_whatever_was_published_before():
    assert previous("v2.0.0-beta.2") == "v2.0.0-beta.1"
    assert previous("v2.1.0-beta.1") == "v2.0.0"


def test_first_release_and_drafts():
    assert previous("v1.9.0") is None
    assert previous("v3.0.0") == "v2.1.0-beta.1"  # a draft is not a release: compare with the latest one


def test_an_unreadable_listing_is_an_error_not_a_first_release():
    with pytest.raises(OSError):
        previous("v2.0.0", None)
    with pytest.raises(OSError):
        release.previous("o/r", "v2", lambda url: (_ for _ in ()).throw(OSError("HTTP 500")))


@pytest.fixture
def repo(tmp_path):
    r = Repo(tmp_path / "r")
    r.release("v1", {BASE + "__init__.py": "import os\nos.system('ls')\nURL = 'https://a.example.org'\n"},
              manifest={})
    return r


def test_first_release_is_a_scan_without_change_noise(repo):
    report = diff(str(repo.path), None, "v1")
    ids = {f.rule_id for f in report.findings}
    assert "CODE010" in ids and not ids & {"DIFF001", "DIFF010", "DIFF040"}
    out = valid(report.to_dict())
    assert out["from"] == {"ref": None, "sha": None, "score": 0} and out["score"] == report.score


def test_cli_update_writes_json_and_markdown_in_one_run(repo, tmp_path, monkeypatch, capsys):
    repo.release("v2", {BASE + "x.py": "eval(input())\n"})
    asked = []
    monkeypatch.setattr(release, "previous", lambda r, t: asked.append(t) or "v1")
    saved = tmp_path / "report.json"
    code = main(["update", str(repo.path), "v2", "--format", "markdown", "--save-json", str(saved), "--fail-above", "4"])
    assert code == 1 and asked == ["v2"]
    assert capsys.readouterr().out.startswith("# ha-customs diff")
    out = valid(json.loads(saved.read_text(encoding="utf-8")))
    assert out["from"]["ref"] == "v1" and out["findings"][0]["rule_id"] == "CODE001"


def test_cli_update_previous_override_and_lookup_failure(repo, monkeypatch, capsys):
    def broken(r, t):
        raise OSError("HTTP 502")

    monkeypatch.setattr(release, "previous", broken)
    assert main(["update", str(repo.path), "v1"]) == 2
    assert "HTTP 502" in capsys.readouterr().err
    assert main(["update", str(repo.path), "v1", "--previous", "v1"]) == 0
