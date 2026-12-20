"""Report formats: the versioned JSON layout and the Markdown rendering. No network."""

import json
import random
import re
from importlib import resources

import jsonschema
import pytest
from test_diff import BASE, Repo
from test_llm import THEFT, Fake, entry, integration, review
from test_release import HACS, HONEST, github, make_zip

from ha_customs import Finding, Report, Severity, __version__, markdown, release, scan
from ha_customs.cli import main
from ha_customs.diff import diff
from ha_customs.gittree import materialize

SCHEMA = json.loads(resources.files("ha_customs").joinpath("report.schema.json").read_text(encoding="utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA, format_checker=jsonschema.FormatChecker())


def valid(out: dict) -> dict:
    VALIDATOR.validate(out)
    return out


def test_schema_is_a_valid_json_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)


def test_scan_json_is_versioned_and_valid(tmp_path):
    out = valid(scan(integration(tmp_path, {"__init__.py": THEFT})).to_dict())
    assert out["schema_version"] == 1 and out["kind"] == "scan"
    assert out["tool"] == {"name": "ha-customs", "version": __version__}


def test_scan_paths_are_relative_to_the_scanned_folder(tmp_path):
    root = integration(tmp_path, {"__init__.py": THEFT})
    out = scan(root).to_dict()
    files = {f["file"] for f in out["findings"] if f["file"]}
    assert files == {"custom_components/demo/__init__.py"}
    assert out["target"] == tmp_path.name
    assert str(tmp_path) not in json.dumps(out).replace("\\\\", "\\")  # JSON doubles Windows separators


def test_model_review_is_valid_and_stays_apart(tmp_path):
    report = review(integration(tmp_path, {"__init__.py": THEFT}), Fake({"findings": [entry()]}))
    out = valid(report.to_dict())
    assert out["llm"]["findings"][0]["source"] == "llm"
    assert all(f["source"] == "static" for f in out["findings"])


def test_diff_json_is_valid(tmp_path):
    repo = Repo(tmp_path / "r")
    repo.release("v1", {BASE + "__init__.py": "X = 1\n"}, manifest={})
    repo.release("v2", {BASE + "__init__.py": "import os\nos.system('ls')\nURL = 'https://new.example.org/x'\n"})
    out = valid(diff(str(repo.path), "v1", "v2").to_dict())
    assert out["kind"] == "diff" and out["new_hosts"] == ["new.example.org"]
    assert out["findings"][0]["rule_id"] == "CODE010"


def test_release_json_is_valid(tmp_path):
    repo = Repo(tmp_path / "r")
    repo.release("v1", {BASE + "__init__.py": "X = 1\n", "hacs.json": HACS}, manifest={})
    tree = materialize(repo.path, "v1", tmp_path / "tree" / "repo")
    fetch, get = github({"v1": make_zip(HONEST | {"__init__.py": "eval(input())\n"})})
    report = Report("o/r v1", release.audit(tree, "o/r", "v1", tmp_path / "work", fetch, get), kind="release")
    out = valid(report.to_dict())
    assert out["kind"] == "release" and any(f["file"].startswith("zip:") for f in out["findings"] if f["file"])


def _described(kind: str) -> set[str]:
    keys = set(SCHEMA["properties"])
    for branch in SCHEMA["allOf"]:
        kinds = branch["if"]["properties"]["kind"]
        if kind in kinds.get("enum", [kinds.get("const")]):
            keys |= set(branch["then"]["properties"])
    return keys


def test_every_field_a_report_emits_is_described_in_the_schema(tmp_path):
    repo = Repo(tmp_path / "r")
    repo.release("v1", {BASE + "__init__.py": "X = 1\n"}, manifest={})
    repo.release("v2", {BASE + "__init__.py": "X = 2\n"})
    reports = {"scan": scan(integration(tmp_path / "s", {"__init__.py": THEFT})).to_dict(),
               "diff": diff(str(repo.path), "v1", "v2").to_dict(),
               "release": Report("o/r v1", [], kind="release").to_dict()}
    for kind, out in reports.items():
        assert set(out) - _described(kind) == set(), kind


def test_order_does_not_depend_on_discovery_order():
    findings = [Finding("NET010", Severity.INFO, "contacts host a.org", "b.py", 3),
                Finding("CODE001", Severity.HIGH, "eval", "b.py", 9),
                Finding("CODE001", Severity.HIGH, "eval", "a.py", 9),
                Finding("MAN020", Severity.LOW, "no codeowners", "manifest.json")]
    shuffled = findings[:]
    random.Random(1).shuffle(shuffled)
    first, second = Report("t", findings).to_dict(), Report("t", shuffled).to_dict()
    assert first == second
    assert [(f["rule_id"], f["file"]) for f in first["findings"]] == [
        ("CODE001", "a.py"), ("CODE001", "b.py"), ("MAN020", "manifest.json"), ("NET010", "b.py")]


# --- Markdown: the audited text is shown, never interpreted ---

HOSTILE = "see [docs](https://evil.example) <img src=x onerror=alert(1)> @octocat | *bold* \x1b[31m\nnext"


def test_markdown_neutralises_audited_text():
    report = Report("o/r", [Finding("CODE001", Severity.HIGH, HOSTILE, "a.py", 2, snippet="x = `y` ``z``")])
    out = markdown.render(report)
    assert not re.search(r"(?<!\\)\]\(|(?<!\\)<img", out) and "\x1b" not in out  # only escaped forms
    assert "@octocat" not in out and "@⁠octocat" in out
    assert "\\| \\*bold\\*" in out  # no table cell break, no emphasis
    assert "next" in next(line for line in out.splitlines() if "CODE001" in line)  # a newline cannot split it
    assert "  ``` x = `y` ``z`` ```" in out  # the fence is longer than any backtick run inside


def test_markdown_code_span_edges():
    assert markdown.code("`a") == "`` `a ``"
    assert markdown.code("plain") == "`plain`"
    assert markdown.code("") == ""


def test_markdown_scan_report(tmp_path):
    root = integration(tmp_path, {"__init__.py": THEFT})
    out = markdown.render(scan(root))
    assert out.startswith("# ha-customs scan: ")
    assert "**Risk " in out and "not a safety certificate" in out
    assert "custom_components/demo/__init__.py" in out and str(tmp_path) not in out.replace("\\", "")
    assert str(tmp_path.parent.name) not in out.replace("\\", "")
    assert out.rstrip().endswith("report schema v1.")


def test_markdown_diff_report(tmp_path):
    repo = Repo(tmp_path / "r")
    repo.release("v1", {BASE + "__init__.py": "import os\nos.system('a')\n"}, manifest={})
    repo.release("v2", {BASE + "__init__.py": "URL = 'https://new.example.org/x'\n"})
    out = markdown.render(diff(str(repo.path), "v1", "v2"))
    assert "**New risk " in out and "## New hosts named in the code" in out
    assert "## No longer present (1)" in out and "CODE010" in out


RISKY = ("import os\nfrom homeassistant.components.frontend import add_extra_js_url\n"
         "def f(hass):\n    os.system('x')\n    add_extra_js_url(hass, '/x')\n")


def test_gaps_say_what_was_not_read(tmp_path):
    from ha_customs.coverage import gaps

    root = integration(tmp_path, {"__init__.py": "X = 1\n", "card.js": "x", "b`d.py": "def (:\n"})
    assert gaps(scan(root).coverage) == ["1 file(s) not read", "1 JavaScript/HTML file(s) not analysed"]
    assert gaps(scan(integration(tmp_path / "clean", {"__init__.py": "X = 1\n"})).coverage) == []
    assert gaps(None) == []


def test_markdown_scan_shows_capabilities_and_coverage(tmp_path):
    root = integration(tmp_path, {"__init__.py": RISKY, "card.js": "x", "b`d.py": "def (:\n"})
    out = markdown.render(scan(root))
    assert "## Capabilities" in out and "- `process_exec`: runs other programs" in out
    assert "## Coverage" in out and "- 1 JavaScript/HTML file(s) not analysed" in out
    assert "Not read: ``custom_components/demo/b`d.py``" in out  # audited text, in a code span


def test_markdown_scan_read_in_full_says_so(tmp_path):
    out = markdown.render(scan(integration(tmp_path, {"__init__.py": "X = 1\n"})))
    assert "## Coverage" in out and "Every file that can run was read." in out and "## Capabilities" not in out


def test_markdown_diff_leads_with_new_capabilities(tmp_path):
    repo = Repo(tmp_path / "r")
    repo.release("v1", {BASE + "__init__.py": "X = 1\n"}, manifest={})
    repo.release("v2", {BASE + "__init__.py": RISKY, BASE + "www/card.js": "x"})
    out = markdown.render(diff(str(repo.path), "v1", "v2"))
    assert "**New capabilities:** `process_exec` (runs other programs), `serves_frontend`" in out
    assert "- 1 JavaScript/HTML file(s) not analysed" in out


def test_text_output_shows_capabilities_and_gaps(tmp_path, capsys):
    root = integration(tmp_path, {"__init__.py": RISKY, "card.js": "x"})
    main(["scan", str(root)])
    out = capsys.readouterr().out
    assert "  capabilities: process_exec, serves_frontend" in out
    assert "  coverage: 1 JavaScript/HTML file(s) not analysed" in out
    repo = Repo(tmp_path / "r")
    repo.release("v1", {BASE + "__init__.py": "X = 1\n"}, manifest={})
    repo.release("v2", {BASE + "__init__.py": RISKY})
    main(["diff", str(repo.path), "v1", "v2"])
    out = capsys.readouterr().out
    assert "  new capabilities: process_exec (runs other programs), serves_frontend" in out
    assert "not analysed" not in out


def test_markdown_model_review_is_labelled(tmp_path):
    report = review(integration(tmp_path, {"__init__.py": THEFT}), Fake({"findings": [entry()]}))
    out = markdown.render(report)
    assert "## Language model review" in out and "Probabilistic" in out and "(high confidence)" in out


# --- command line ---


def test_cli_formats(tmp_path, capsys):
    root = integration(tmp_path, {"__init__.py": THEFT})
    main(["scan", str(root), "--json"])
    as_json = capsys.readouterr().out
    main(["scan", str(root), "--format", "json"])
    assert capsys.readouterr().out == as_json
    valid(json.loads(as_json))
    main(["scan", str(root), "--format", "markdown"])
    assert capsys.readouterr().out.startswith("# ha-customs scan")
    with pytest.raises(SystemExit):
        main(["scan", str(root), "--json", "--format", "markdown"])


@pytest.mark.parametrize("argv", [["scan", "."], ["diff", ".", "v1", "v2"], ["update", "o/r", "v2", "--previous", "v1"]])
def test_an_unexpected_error_is_exit_2_not_a_verdict(monkeypatch, capsys, argv):
    """Exit 1 means "above the threshold": a crash must never read as a verdict, in CI or in the Action."""
    from ha_customs import cli

    def boom(*args, **kwargs):
        raise RuntimeError("analyser bug")

    monkeypatch.setattr(cli, "scan", boom)
    monkeypatch.setattr(cli, "diff", boom)
    assert main(argv) == 2
    err = capsys.readouterr().err
    assert "RuntimeError: analyser bug" in err and "not a verdict" in err
