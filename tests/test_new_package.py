"""DIFF005: an update adds a dependency whose PyPI package is itself brand new, or missing."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from test_diff import BASE, Repo, ids

from ha_customs import Severity
from ha_customs.rules import deps


def package(*ages):
    """PyPI's answer for a package with one release per age, in days."""
    stamp = [(datetime.now(UTC) - timedelta(days=a)).strftime("%Y-%m-%dT%H:%M:%S.%fZ") for a in ages]
    return {"releases": {f"1.{i}": [{"upload_time_iso_8601": s}] for i, s in enumerate(stamp)} | {"0.0": []}}


class PyPI:
    def __init__(self, answer):
        self.answer, self.urls = answer, []

    def __call__(self, url):
        self.urls.append(url)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.fixture
def repo(tmp_path):
    r = Repo(tmp_path / "r")
    r.release("v1", {BASE + "__init__.py": ""}, manifest={"requirements": ["foo==1.0"]})
    return r


def update(repo, requirements, answer):
    repo.release("v2", manifest={"requirements": requirements})
    fetch = PyPI(answer)
    return repo.diff(pypi_fetch=fetch), fetch


def test_new_dependency_new_to_pypi(repo):
    report, fetch = update(repo, ["foo==1.0", "Evil_Pkg[x]==1.0"], package(3, 1))
    [hit] = [f for f in report.findings if f.rule_id == "DIFF005"]
    assert hit.severity == Severity.HIGH and hit.file == BASE + "manifest.json"
    assert "evil-pkg" in hit.message and "3 day(s) ago" in hit.message
    assert "DIFF001" in ids(report)
    assert fetch.urls == ["https://pypi.org/pypi/evil-pkg/json"]


def test_the_first_release_counts_not_the_last(repo):
    report, _ = update(repo, ["foo==1.0", "bar==9"], package(400, 1))
    assert "DIFF001" in ids(report) and "DIFF005" not in ids(report)


def test_the_limit_is_thirty_days(repo):
    report, _ = update(repo, ["foo==1.0", "bar==9"], package(deps.NEW_PACKAGE_DAYS + 0.1))
    assert "DIFF005" not in ids(report)
    repo.release("v3", manifest={"requirements": ["foo==1.0", "bar==9", "baz==1"]})
    assert "DIFF005" in ids(repo.diff("v2", "v3", pypi_fetch=PyPI(package(deps.NEW_PACKAGE_DAYS - 0.1))))


@pytest.mark.parametrize("answer", [None, {"releases": {}}, {"releases": {"1.0": []}}])
def test_a_package_that_is_not_on_pypi(repo, answer):
    report, _ = update(repo, ["foo==1.0", "bar==9"], answer)
    [hit] = [f for f in report.findings if f.rule_id == "DIFF005"]
    assert hit.severity == Severity.HIGH and "not on PyPI" in hit.message


def test_only_new_names_are_looked_up(repo):
    report, fetch = update(repo, ["foo==2.0", "git+https://github.com/a/b@main", "x @ https://h.example/x.whl"],
                           package(1))
    assert fetch.urls == [] and "DIFF005" not in ids(report)


def test_a_first_release_is_not_news(repo):
    fetch = PyPI(package(1))
    assert "DIFF005" not in ids(repo.diff(None, "v1", pypi_fetch=fetch)) and fetch.urls == []


@pytest.mark.parametrize("answer", [OSError("unreachable"), ValueError("not JSON"), [], {"releases": 3},
                                    {"releases": {"1": [{}]}}, {"releases": {"1": [{"upload_time_iso_8601": "x"}]}}])
def test_a_failed_lookup_stays_visible(repo, answer):
    report, _ = update(repo, ["foo==1.0", "bar==9"], answer)
    [note] = [f for f in report.findings if f.rule_id == "DEP000"]
    assert note.severity == Severity.INFO and "bar" in note.message and "DIFF005" not in ids(report)


def test_the_number_of_lookups_is_bounded(repo):
    names = [f"p{i}==1" for i in range(deps.MAX_PYPI_LOOKUPS + 5)]
    report, fetch = update(repo, names, package(900))
    assert len(fetch.urls) == deps.MAX_PYPI_LOOKUPS
    [note] = [f for f in report.findings if f.rule_id == "DEP000"]
    assert "5 " in note.message


def test_nothing_is_sent_without_asking(repo, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network")

    monkeypatch.setattr("urllib.request.urlopen", forbidden)
    repo.release("v2", manifest={"requirements": ["foo==1.0", "bar==9"]})
    assert ids(repo.diff()) == {"DIFF001"}


def test_online_turns_it_on(repo, monkeypatch):
    fetch = PyPI(package(1))
    monkeypatch.setattr("ha_customs.diff.health.github_fetcher", lambda token: fetch if token is None else None)
    repo.release("v2", manifest={"requirements": ["foo==1.0", "bar==9"]})
    report = repo.diff(online=True, osv_fetch=lambda payload: {"results": []})
    assert "DIFF005" in ids(report) and fetch.urls
    json.dumps(report.to_dict())
