"""The integration's HA-free decisions, on any platform and without Home Assistant installed."""

import importlib.util
import json
from pathlib import Path

import pytest

# Loaded by path: importing the package would run custom_components/customs/__init__.py, which needs
# Home Assistant. logic.py itself depends on the standard library and ha_customs only.
_PATH = Path(__file__).resolve().parents[1] / "custom_components" / "customs" / "logic.py"
_SPEC = importlib.util.spec_from_file_location("customs_logic", _PATH)
logic = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(logic)


def test_release_url_gives_repo_and_tag():
    url = "https://github.com/dasimon135/daikin_madoka/releases/tag/v3.16.0-beta.3"
    assert logic.release_target(url) == ("dasimon135/daikin_madoka", "v3.16.0-beta.3")


def test_release_url_elsewhere_gives_nothing():
    assert logic.release_target("https://gitlab.com/a/b/releases/tag/v1") is None
    assert logic.release_target(None) is None


def test_manifest_repo_from_issue_tracker_or_documentation():
    assert logic.manifest_repo({"issue_tracker": "https://github.com/Owner/Repo/issues"}) == "owner/repo"
    assert logic.manifest_repo({"documentation": "https://github.com/owner/repo.git"}) == "owner/repo"


def test_manifest_repo_absent_or_foreign():
    assert logic.manifest_repo({"documentation": "https://www.home-assistant.io/x"}) is None
    assert logic.manifest_repo({"documentation": 42}) is None


def test_match_domain_needs_exactly_one_folder():
    manifests = {"a": {"documentation": "https://github.com/o/r"}, "b": {"documentation": "https://github.com/o/s"}}
    assert logic.match_domain("O/R", manifests) == "a"
    assert logic.match_domain("o/x", manifests) is None
    manifests["c"] = {"issue_tracker": "https://github.com/o/r/issues"}
    assert logic.match_domain("o/r", manifests) is None  # ambiguous: audit nothing rather than the wrong folder


def test_repair_threshold_is_inclusive():
    assert logic.raises_repair(15, 15)
    assert not logic.raises_repair(14, 15)


def test_severity_follows_level():
    assert logic.issue_severity("high") == "error"
    assert logic.issue_severity("medium") == "warning"


HOSTILE = "[click](https://evil.example) ![x](https://evil.example/a.png) @someone #12"


def test_placeholders_neutralise_hostile_text():
    report = {"score": 20, "findings": [{"severity": "HIGH", "rule_id": "EXEC001", "message": HOSTILE}] * 4}
    ph = logic.repair_placeholders(report, "Evil [x](y)", "v1", "v2", "o/r")
    assert "](" not in ph["findings"].replace("\\](", "") and "](" not in ph["name"].replace("\\](", "")
    assert ph["findings"].count("\n") == 2  # three findings at most
    assert ph["score"] == "20"


def test_placeholders_say_where_each_finding_is():
    # Watchman 0.8.4 on the real HA: three CODE030 findings read as the same line three times.
    found = {"severity": "HIGH", "rule_id": "CODE030", "message": "references core.config_entries"}
    report = {
        "score": 45,
        "findings": [
            {**found, "file": "custom_components/watchman/utils/parser_core.py", "line": 554},
            {**found, "file": "custom_components/watchman/utils/parser_core.py", "line": 612},
            {**found, "file": ".github/workflows/tests.yml", "line": None},
        ],
    }
    lines = logic.repair_placeholders(report, "Watchman", "v0.6.5", "v0.8.4", "o/r")["findings"].split("\n")
    assert len(set(lines)) == 3
    assert lines[0].endswith("`custom_components/watchman/utils/parser_core.py:554`")
    assert lines[2].endswith("`.github/workflows/tests.yml`")


def test_placeholders_keep_a_hostile_file_name_inert():
    report = {"score": 20, "findings": [{"severity": "HIGH", "rule_id": "X", "message": "m", "file": HOSTILE}]}
    assert logic.repair_placeholders(report, "n", "v1", "v2", "o/r")["findings"].endswith(f"`{HOSTILE}`")


def test_placeholders_without_findings():
    ph = logic.repair_placeholders({"score": 0, "findings": []}, "n", "v1", "v2", "o/r")
    assert ph["findings"] == ""


def test_placeholders_name_new_capabilities_and_what_was_not_read():
    report = {"score": 15, "findings": [], "capabilities_added": ["process_exec"],
              "coverage": {"complete": False, "python_read": 1, "not_read": ["x.py"], "javascript": 2, "binaries": 0,
                           "release_zip": False, "dependencies_checked": False}}
    details = logic.repair_placeholders(report, "n", "v1", "v2", "o/r")["details"]
    assert details == ("New capabilities: `process_exec` (runs other programs).\n\n"
                       "Coverage: 1 file(s) not read; 2 JavaScript/HTML file(s) not analysed; "
                       "release zip not compared with its tag.\n\n")


@pytest.mark.parametrize("extra", [{}, {"capabilities_added": [], "coverage": {
    "complete": True, "python_read": 3, "not_read": [], "javascript": 0, "binaries": 0, "release_zip": None,
    "dependencies_checked": False}}])
def test_placeholders_say_nothing_more_when_everything_was_read(extra):
    # {}: a report cached by a version of the library without these fields.
    assert logic.repair_placeholders({"score": 15, "findings": [], **extra}, "n", "v1", "v2", "o/r")["details"] == ""


def test_placeholders_keep_an_unknown_capability_inert():
    report = {"score": 15, "findings": [], "capabilities_added": ["[x](https://evil.example)"]}
    details = logic.repair_placeholders(report, "n", "v1", "v2", "o/r")["details"]
    assert "](" not in details.replace("\\](", "")


def test_compare_link_quotes_the_versions():
    ph = logic.repair_placeholders({"score": 15, "findings": []}, "n", "v1.0", "v2/x)(y", "Owner/Re.po")
    assert ph["compare_url"] == "https://github.com/Owner/Re.po/compare/v1.0...v2%2Fx%29%28y"


def test_scan_installed_reads_each_integration(tmp_path):
    (tmp_path / "good").mkdir()
    (tmp_path / "good" / "manifest.json").write_bytes(json.dumps({"domain": "good", "name": "Good"}).encode())
    (tmp_path / "good" / "__init__.py").write_bytes(b"import os\nos.system('x')\n")
    reports, manifests = logic.scan_installed(tmp_path)
    assert manifests["good"]["name"] == "Good"
    assert reports["good"]["score"] > 0 and reports["good"]["target"] == "good"


def test_scan_installed_skips_folders_without_a_readable_manifest(tmp_path):
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "manifest.json").write_bytes(b"{not json")
    (tmp_path / "bare").mkdir()
    assert logic.scan_installed(tmp_path) == ({}, {})
    assert logic.scan_installed(tmp_path / "missing") == ({}, {})


def _symlink(link, target):
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")


def _integration(folder, repo="o/r"):
    folder.mkdir(parents=True)
    manifest = {"domain": folder.name, "name": folder.name, "issue_tracker": f"https://github.com/{repo}/issues"}
    (folder / "manifest.json").write_bytes(json.dumps(manifest).encode())


def test_scan_installed_skips_a_link_into_another_installed_folder(tmp_path):
    # Spook links its sub integrations from spook/integrations/ into custom_components/.
    _integration(tmp_path / "parent")
    _integration(tmp_path / "parent" / "integrations" / "child")
    _symlink(tmp_path / "child", tmp_path / "parent" / "integrations" / "child")
    reports, manifests = logic.scan_installed(tmp_path)
    assert sorted(reports) == sorted(manifests) == ["parent"]
    assert logic.match_domain("o/r", manifests) == "parent"


def test_scan_installed_keeps_a_link_to_code_outside(tmp_path):
    # A developer's checkout linked into custom_components/ is the only copy: it is scored.
    _integration(tmp_path / "elsewhere" / "dev")
    root = tmp_path / "custom_components"
    root.mkdir()
    _symlink(root / "dev", tmp_path / "elsewhere" / "dev")
    reports, _ = logic.scan_installed(root)
    assert list(reports) == ["dev"]


def test_matching_domains_lists_every_folder_of_a_repository():
    manifests = {"a": {"documentation": "https://github.com/o/r"}, "b": {"issue_tracker": "https://github.com/o/r/issues"}}
    assert logic.matching_domains("o/r", manifests) == ["a", "b"]
    assert logic.matching_domains("o/x", manifests) == []


def test_scan_installed_keeps_scoring_when_one_folder_breaks_the_scanner(tmp_path, monkeypatch, caplog):
    for name in ("bad", "good"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "manifest.json").write_bytes(json.dumps({"domain": name, "name": name}).encode())
        (tmp_path / name / "__init__.py").write_bytes(b"import os\nos.system('x')\n")
    real = logic.scan

    def scan(folder):
        if Path(folder).name == "bad":
            raise RuntimeError("analyser bug")
        return real(folder)

    monkeypatch.setattr(logic, "scan", scan)
    reports, manifests = logic.scan_installed(tmp_path)
    assert set(reports) == set(manifests) == {"bad", "good"}
    assert reports["good"]["score"] > 0
    bad = reports["bad"]
    assert bad["schema_version"] == 1 and bad["target"] == "bad"
    assert [f["rule_id"] for f in bad["findings"]] == ["CODE099"]
    assert "RuntimeError: analyser bug" in bad["findings"][0]["message"]
    assert "analyser bug" in caplog.text


@pytest.mark.parametrize(("url", "repo"), [
    ("https://github.com/Owner/repo", "Owner/repo"),
    ("https://github.com/owner/repo.git", "owner/repo"),
    ("https://github.com/owner/repo/releases/tag/v2", "owner/repo"),
    ("https://gitlab.com/owner/repo", None),
    (None, None),
])
def test_release_repo_from_any_github_url(url, repo):
    assert logic.release_repo(url) == repo


def _report(*findings, capabilities=(), score=15):
    keys = ("rule_id", "severity", "file", "line", "message")
    return {"score": score, "capabilities": list(capabilities), "findings": [dict(zip(keys, f)) for f in findings]}


HIGH = ("CODE030", "HIGH", "a.py", 12, "references sensitive HA path/data 'secrets.yaml'")


def test_review_fingerprint_ignores_line_numbers_and_order():
    other = ("CODE011", "MEDIUM", "b.py", 3, "call to subprocess.run()")
    moved = (*HIGH[:3], 40, HIGH[4])
    assert logic.review_fingerprint(_report(HIGH, other)) == logic.review_fingerprint(_report(other, moved))


def test_review_fingerprint_ignores_info_findings():
    host = ("NET010", "INFO", "c.py", 1, "contacts host example.com")
    assert logic.review_fingerprint(_report(HIGH, host)) == logic.review_fingerprint(_report(HIGH))


def test_review_fingerprint_changes_with_a_new_finding_or_capability():
    base = logic.review_fingerprint(_report(HIGH))
    assert logic.review_fingerprint(_report(HIGH, HIGH)) != base
    assert logic.review_fingerprint(_report(HIGH, ("CODE030", "HIGH", "z.py", 1, HIGH[4]))) != base
    assert logic.review_fingerprint(_report(HIGH, capabilities=["raw_socket"])) != base


@pytest.mark.parametrize(("score", "stored", "expected"), [
    (14, None, "not_needed"),
    (15, None, "pending"),
    (15, "same", "reviewed"),
    (3, "same", "reviewed"),
    (15, "other", "changed"),
    (3, "other", "not_needed"),
])
def test_review_state(score, stored, expected):
    report = _report(HIGH, score=score)
    fingerprint = {"same": logic.review_fingerprint(report), "other": "0" * 64, None: None}[stored]
    assert logic.review_state(report, 15, fingerprint) == expected


def test_audit_asks_pypi_without_the_github_token(monkeypatch):
    seen = {}

    class Audited:
        def __init__(self):
            self.fingerprints = {}

        def to_dict(self):
            return {"score": 0}

    def fake_diff(repo, ref_a, ref_b, **kwargs):
        seen.update(kwargs)
        return Audited()

    monkeypatch.setattr(logic, "diff", fake_diff)
    monkeypatch.setattr(logic, "github_fetcher", lambda token: f"fetcher({token})")
    here = {"demo": Path("custom_components/demo")}
    assert logic.audit_update("o/r", "v1", "v2", "secret", here) == {"score": 0, "fingerprints": {}}
    assert seen == {"github_fetch": "fetcher(secret)", "pypi_fetch": "fetcher(None)", "installed": here}
