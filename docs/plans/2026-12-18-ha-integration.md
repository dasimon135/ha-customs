# Home Assistant integration Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Ship `custom_components/customs/`, a Home Assistant integration that scores the installed custom integrations, audits each pending HACS update with `ha-customs`, raises a Repair when an update is risky, and exposes a `customs.scan` service.

**Architecture:** The library stays the only place where analysis happens. The integration has one HA-free module (`logic.py`, tested on any platform) and thin HA glue around it: a `DataUpdateCoordinator` for the installed-code scan, an `UpdateAuditor` that watches update entities and runs audits one at a time in the executor, sensors, Repairs and one service. Reports travel as schema v1 dicts (`Report.to_dict()`), the same contract as the command line.

**Tech Stack:** Python 3.12+ (library), Python 3.14 + Home Assistant 2026.10.4 through `pytest-homeassistant-custom-component==0.13.375` (integration tests), ruff 0.17.6, GitHub Actions (hassfest, HACS, PyPI trusted publishing).

Design: `docs/plans/2026-12-18-ha-integration-design.md`.

---

## Ground rules for whoever executes this

- Work only in the worktree `c:\Users\dasim\repos\homeassistant\ha-customs\.worktrees\ha-integration`, branch `feat/ha-integration`. Its venv is `.venv` (`.venv/Scripts/python.exe`). The terminal `python` belongs to another project: never use it.
- Baseline before Task 1: library suite 143 passed, 7 skipped; `ruff check src tests` clean.
- Every behaviour gets a positive AND a negative test (standing project rule).
- Write files with Write/Edit, never with Bash heredocs or `Path.write_text` (CRLF on Windows). No em dash anywhere. Public text in English, except `translations/fr.json`.
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Library tests (`tests/`) run on the host. Integration tests (`tests_ha/`) need Linux: they run in Docker (see "HA test command") and in CI. Docker Desktop is not always running: start it with `"/c/Program Files/Docker/Docker/Docker Desktop.exe"` (about 40 s), or ask David.
- Nothing is pushed, tagged, released or published to PyPI without David's explicit agreement.

### HA test command (Git Bash), called `HA_PYTEST` below

```bash
MSYS_NO_PATHCONV=1 docker run --rm -v "//c/Users/dasim/repos/homeassistant/ha-customs/.worktrees/ha-integration:/src" -w /src python:3.14-slim \
  bash -c "apt-get -qq update >/dev/null && apt-get -qq install -y git >/dev/null && pip install -q -r requirements_test.txt -e . >/dev/null 2>&1 && python -m pytest tests_ha -q -p no:cacheprovider <ARGS>"
```

`tests_ha/pytest.ini` makes `tests_ha` its own rootdir, so the library's `pyproject.toml` pytest settings do not apply there.

---

## Part A: library

### Task 1: a time limit on every git call

`gittree.git()` calls `subprocess.run` without `timeout`. Inside Home Assistant a stuck clone would hold an executor thread forever.

**Files:**
- Modify: `src/ha_customs/gittree.py` (function `git`, around line 31)
- Test: `tests/test_diff.py` (append)

**Step 1: Write the failing tests**

```python
import subprocess

import pytest

from ha_customs import gittree


def test_git_call_that_hangs_becomes_a_git_error(monkeypatch):
    def hang(cmd, **kwargs):
        assert kwargs["timeout"] == gittree.GIT_TIMEOUT
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(gittree.subprocess, "run", hang)
    with pytest.raises(gittree.GitError, match="timed out"):
        gittree.git(None, "clone", "x")


def test_git_call_that_finishes_returns_its_output():
    assert gittree.git(None, "--version").startswith(b"git version")
```

**Step 2: Run, expect the first to FAIL** (`KeyError: 'timeout'`)

Run: `.venv/Scripts/python.exe -m pytest tests/test_diff.py -k git_call -q`

**Step 3: Implement**

In `gittree.py`, below `SUBMODULE`:

```python
GIT_TIMEOUT = 300  # seconds; a clone of a large repository on a slow link stays well under this
```

Replace the body of `git`:

```python
def git(repo: Path | None, *args: str, data: bytes | None = None) -> bytes:
    cmd = ["git", *(["-C", str(repo)] if repo else []), *args]
    try:
        proc = subprocess.run(cmd, input=data, capture_output=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                              check=False, timeout=GIT_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git {args[0]} timed out after {GIT_TIMEOUT} s") from exc
    if proc.returncode:
        raise GitError(proc.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
    return proc.stdout
```

**Step 4: Run the whole library suite**

Run: `.venv/Scripts/python.exe -m pytest -q` then `.venv/Scripts/python.exe -m ruff check src tests`
Expected: 145 passed, 7 skipped; ruff clean.

**Step 5: Commit** `git commit -m "Give every git call a time limit"`

### Task 2: a GitHub fetcher with an explicit token

The integration must not set `GITHUB_TOKEN` in the Home Assistant process environment. `diff()` already accepts `github_fetch`; the library needs a way to build one with a token.

**Files:**
- Modify: `src/ha_customs/health.py` (`github_fetch`, line 38)
- Test: `tests/test_release.py` (append)

**Step 1: Write the failing tests**

```python
import io
import json as _json

from ha_customs import health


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
        return _Resp(_json.dumps({}).encode())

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
```

**Step 2: Run, expect FAIL** (`AttributeError: github_fetcher`)

Run: `.venv/Scripts/python.exe -m pytest tests/test_release.py -k fetcher -q`

**Step 3: Implement** in `health.py`: turn the body of `github_fetch` into a factory, keep `github_fetch` as the environment-driven default so the command line is unchanged.

```python
def github_fetcher(token: str | None) -> Fetcher:
    """A fetcher that sends `token` to the GitHub API, and only to it."""

    def fetch(url: str) -> Any:
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "ha-customs"}
        if token and url.startswith(API + "/"):
            headers["Authorization"] = f"Bearer {token}"
        # ... the existing try/except body of github_fetch, unchanged ...

    return fetch


def github_fetch(url: str) -> Any:
    return github_fetcher(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))(url)
```

Move the existing `try:` / `except` block verbatim into `fetch`. Do not change its behaviour.

**Step 4: Run** the whole suite and ruff. Expected: 148 passed, 7 skipped.

**Step 5: Commit** `git commit -m "Build a GitHub fetcher from an explicit token"`

### Task 3: version 0.2.0

**Files:** `pyproject.toml` (`version = "0.1.0"`), `src/ha_customs/__init__.py` (`__version__ = "0.1.0"`)

Set both to `0.2.0`. Run the suite (the schema tests read `__version__`). Commit `"Version 0.2.0"`.

### Task 4: PyPI publishing workflow (not run until a release)

**Files:**
- Create: `.github/workflows/publish.yml`

```yaml
name: Publish to PyPI

on:
  release:
    types: [published]

permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: actions/setup-python@v7
        with:
          python-version: "3.12"
      - run: pip install build==1.3.0
      - run: python -m build
      - name: The tag matches the package version
        env:
          TAG: ${{ github.event.release.tag_name }}
        run: |
          version=$(python -c "import tomllib;print(tomllib.load(open('pyproject.toml','rb'))['project']['version'])")
          test "v$version" = "$TAG"
      - uses: actions/upload-artifact@v7
        with:
          name: dist
          path: dist/

  publish:
    needs: build
    runs-on: ubuntu-latest
    environment: pypi
    permissions:
      id-token: write
    steps:
      - uses: actions/download-artifact@v7
        with:
          name: dist
          path: dist/
      - uses: pypa/gh-action-pypi-publish@release/v1
```

Before committing, check the current majors of `actions/checkout`, `actions/download-artifact` and `build` against what `ci.yml` uses (`ci.yml` was moved to the Node 24 majors on 2026-12-14) and align. Commit `"Publish to PyPI from a GitHub release (trusted publishing)"`.

David's one-time action, before the first release: on pypi.org, add a pending publisher for project `ha-customs`, owner `dasimon135`, repository `ha-customs`, workflow `publish.yml`, environment `pypi`. The name `ha-customs` was free on PyPI on 2026-12-18.

---

## Part B: integration

### Task 5: test scaffolding and the HA-free logic module

**Files:**
- Create: `requirements_test.txt`
- Create: `tests_ha/pytest.ini`, `tests_ha/__init__.py` (empty), `tests_ha/conftest.py`
- Create: `custom_components/customs/__init__.py` (one docstring line for now), `custom_components/customs/const.py`, `custom_components/customs/logic.py`
- Test: `tests/test_ha_logic.py` (library suite: runs on the host, no HA)

`requirements_test.txt`:

```
# Integration tests only (tests_ha/). The library suite needs `pip install -e ".[dev]"`.
# Pinning phcc pins a matching Home Assistant release (0.13.375 = homeassistant 2026.10.4).
pytest-homeassistant-custom-component==0.13.375
jsonschema>=4
```

`tests_ha/pytest.ini`:

```ini
[pytest]
pythonpath = ..
asyncio_mode = auto
```

`tests_ha/conftest.py`:

```python
import pytest


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield
```

`const.py`:

```python
from typing import Final

DOMAIN: Final = "customs"
CONF_THRESHOLD: Final = "threshold"
CONF_GITHUB_TOKEN: Final = "github_token"
DEFAULT_THRESHOLD: Final = 15  # one HIGH finding, or three MEDIUM ones
UPDATE_PLATFORMS: Final = frozenset({"hacs", "marketplace"})  # HACS became "marketplace" in Core 2026.11
SIGNAL_UPDATES: Final = f"{DOMAIN}_updates"
RETRY_AFTER: Final = 6 * 3600  # seconds
```

To make `logic.py` importable from the library suite, append `"."` to `pythonpath` in `pyproject.toml`: `pythonpath = ["tests", "."]`.

**Step 1: Write the failing tests** (`tests/test_ha_logic.py`)

```python
from custom_components.customs import logic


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
    ph = logic.repair_placeholders(report, "Evil [x](y)", "v1", "v2")
    assert "](" not in ph["findings"].replace("\\](", "") and "](" not in ph["name"].replace("\\](", "")
    assert ph["findings"].count("\n") == 2  # three findings at most
    assert ph["score"] == "20"


def test_placeholders_without_findings():
    ph = logic.repair_placeholders({"score": 0, "findings": []}, "n", "v1", "v2")
    assert ph["findings"] == ""
```

**Step 2: Run, expect FAIL** (import error). Run: `.venv/Scripts/python.exe -m pytest tests/test_ha_logic.py -q`

**Step 3: Implement** `custom_components/customs/logic.py`:

```python
"""Everything the integration decides, without Home Assistant: tested on any platform."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import unquote

from ha_customs.diff import diff
from ha_customs.health import github_fetcher
from ha_customs.markdown import text
from ha_customs.scanner import find_integrations, scan

_NAME = r"[A-Za-z0-9_.-]+"
RELEASE_URL = re.compile(rf"^https://github\.com/({_NAME}/{_NAME})/releases/tag/([^/?#]+)$")
REPO_URL = re.compile(rf"^https://github\.com/({_NAME}/{_NAME}?)(?:\.git)?(?:[/?#].*)?$")


def release_target(url: object) -> tuple[str, str] | None:
    """(OWNER/REPO, tag) from the release_url of an update entity."""
    m = RELEASE_URL.match(url) if isinstance(url, str) else None
    return (m[1], unquote(m[2])) if m else None


def manifest_repo(manifest: dict) -> str | None:
    for key in ("issue_tracker", "documentation"):
        url = manifest.get(key)
        if isinstance(url, str) and (m := REPO_URL.match(url.strip())):
            return m[1].removesuffix(".git").lower()
    return None


def match_domain(repo: str, manifests: dict[str, dict]) -> str | None:
    hits = [d for d, m in manifests.items() if manifest_repo(m) == repo.lower()]
    return hits[0] if len(hits) == 1 else None


def raises_repair(score: int, threshold: int) -> bool:
    return score >= threshold


def issue_severity(level: str) -> str:
    return "error" if level == "high" else "warning"


def repair_placeholders(report: dict, name: str, from_version: str, to_version: str) -> dict[str, str]:
    """Repairs render Markdown and every finding comes from the audited code: all of it goes through text()."""
    lines = [f"- {text(f['severity'])} {text(f['rule_id'])}: {text(f['message'])}" for f in report["findings"][:3]]
    return {
        "name": text(name, 80),
        "from_version": text(from_version, 80),
        "to_version": text(to_version, 80),
        "score": str(report["score"]),
        "findings": "\n".join(lines),
    }


def scan_installed(root: Path) -> tuple[dict[str, dict], dict[str, dict]]:
    """(reports, manifests) by domain for every integration folder under custom_components/."""
    reports: dict[str, dict] = {}
    manifests: dict[str, dict] = {}
    if not root.is_dir():
        return reports, manifests
    for folder in find_integrations(root):
        try:
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(manifest, dict):
            continue
        manifests[folder.name] = manifest
        reports[folder.name] = scan(folder).to_dict()
    return reports, manifests


def audit_update(repo: str, installed: str, latest: str, token: str | None) -> dict:
    """What updating from `installed` to `latest` brings. Blocking: run it in the executor."""
    return diff(repo, installed, latest, github_fetch=github_fetcher(token)).to_dict()
```

Add two tests for `scan_installed` in the same file:

```python
import json as _json


def test_scan_installed_reads_each_integration(tmp_path):
    (tmp_path / "good").mkdir()
    (tmp_path / "good" / "manifest.json").write_bytes(_json.dumps({"domain": "good", "name": "Good"}).encode())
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
```

Check that `os.system` is actually scored by an existing rule before relying on it (`grep -rn "system" src/ha_customs/rules`); pick another construct from `tests/malicious_samples.py` if not.

**Step 4: Run** `.venv/Scripts/python.exe -m pytest -q` and `.venv/Scripts/python.exe -m ruff check src tests custom_components`. Expected: all pass.

**Step 5: Commit** `"Integration scaffolding and its HA-free decisions"`

### Task 6: manifest, config flow, options, translations

**Files:**
- Create: `custom_components/customs/manifest.json`, `config_flow.py`, `strings.json`, `translations/en.json`, `translations/fr.json`
- Create: `hacs.json` (repo root)
- Test: `tests_ha/test_config_flow.py`

`manifest.json` (keys: `domain`, `name`, then alphabetical, or hassfest fails):

```json
{
  "domain": "customs",
  "name": "Customs",
  "codeowners": ["@dasimon135"],
  "config_flow": true,
  "documentation": "https://github.com/dasimon135/ha-customs",
  "integration_type": "service",
  "iot_class": "cloud_polling",
  "issue_tracker": "https://github.com/dasimon135/ha-customs/issues",
  "requirements": ["ha-customs==0.2.0"],
  "single_config_entry": true,
  "version": "0.2.0"
}
```

`hacs.json`: `{"name": "Customs", "homeassistant": "2026.10.0", "render_readme": true}` (no `domains` key).

`config_flow.py`:

```python
from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigFlow, ConfigFlowResult, OptionsFlowWithReload
from homeassistant.core import callback
from homeassistant.helpers.selector import (
    NumberSelector, NumberSelectorConfig, NumberSelectorMode, TextSelector, TextSelectorConfig, TextSelectorType,
)

from .const import CONF_GITHUB_TOKEN, CONF_THRESHOLD, DEFAULT_THRESHOLD, DOMAIN


class CustomsConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(title="Customs", data={}, options={CONF_THRESHOLD: DEFAULT_THRESHOLD})
        return self.async_show_form(step_id="user")

    @staticmethod
    @callback
    def async_get_options_flow(config_entry) -> CustomsOptionsFlow:
        return CustomsOptionsFlow()


class CustomsOptionsFlow(OptionsFlowWithReload):
    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data=user_input)
        current = self.config_entry.options
        schema = vol.Schema({
            vol.Required(CONF_THRESHOLD, default=current.get(CONF_THRESHOLD, DEFAULT_THRESHOLD)): vol.All(
                NumberSelector(NumberSelectorConfig(min=1, max=100, step=1, mode=NumberSelectorMode.BOX)),
                vol.Coerce(int),
            ),
            vol.Optional(CONF_GITHUB_TOKEN, description={"suggested_value": current.get(CONF_GITHUB_TOKEN)}):
                TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
        })
        return self.async_show_form(step_id="init", data_schema=schema)
```

`strings.json` (and the same in `translations/en.json`; French in `fr.json`):

```json
{
  "config": {
    "step": {
      "user": {
        "title": "Customs",
        "description": "Scores the installed custom integrations and audits each update HACS proposes before you install it. A score sorts, it does not certify."
      }
    },
    "abort": {"single_instance_allowed": "Customs is already set up."}
  },
  "options": {
    "step": {
      "init": {
        "data": {"threshold": "Repair threshold", "github_token": "GitHub token (optional)"},
        "data_description": {
          "threshold": "An update whose new risk score reaches this value raises a Repair. 15 is one HIGH finding or three MEDIUM ones.",
          "github_token": "Read-only token, no scope needed. Without it GitHub allows 60 requests an hour."
        }
      }
    }
  },
  "entity": {
    "sensor": {
      "risk_score": {"name": "Risk score"},
      "update_risk": {"name": "Update risk"}
    }
  },
  "issues": {
    "risky_update": {
      "title": "Risky update for {name}",
      "description": "Updating {name} from {from_version} to {to_version} brings a risk score of {score}/100.\n\n{findings}\n\nA score sorts, it does not certify. Read the release notes before you update."
    },
    "git_missing": {
      "title": "Customs cannot audit updates",
      "description": "The git command is not installed on this system, so updates are not audited. The installed integrations are still scored."
    }
  },
  "services": {
    "scan": {
      "name": "Scan",
      "description": "Scans the installed custom integrations again and returns the reports.",
      "fields": {"domain": {"name": "Domain", "description": "Scan this integration only."}}
    }
  },
  "exceptions": {
    "unknown_domain": {"message": "No installed custom integration named {domain}."},
    "scan_failed": {"message": "The scan failed: {error}"}
  }
}
```

**Step 1: Write the failing tests** (`tests_ha/test_config_flow.py`)

```python
from homeassistant import config_entries
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs.const import CONF_THRESHOLD, DEFAULT_THRESHOLD, DOMAIN


async def test_user_step_creates_the_entry_with_the_default_threshold(hass):
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["options"] == {CONF_THRESHOLD: DEFAULT_THRESHOLD}


async def test_second_entry_is_refused(hass):
    MockConfigEntry(domain=DOMAIN).add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "single_instance_allowed"
```

Options-flow tests come in Task 9, once setup exists (the options flow reloads the entry).

**Step 2: Run, expect FAIL.** `HA_PYTEST tests_ha/test_config_flow.py`

**Step 3: Implement** the files above. `__init__.py` needs `async_setup_entry` returning `True` and `async_unload_entry` returning `True` for the flow test to create an entry; Task 7 fills them in.

**Step 4: Run, expect PASS.**

**Step 5: Commit** `"Config flow, options, translations"`

### Task 7: installed-code coordinator and setup

**Files:**
- Create: `custom_components/customs/coordinator.py`
- Modify: `custom_components/customs/__init__.py`
- Test: `tests_ha/test_init.py`

`coordinator.py`:

```python
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from . import logic
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)


@dataclass
class Installed:
    reports: dict[str, dict] = field(default_factory=dict)
    manifests: dict[str, dict] = field(default_factory=dict)


class InstalledCoordinator(DataUpdateCoordinator[Installed]):
    """Scores what is installed under custom_components/. Local only: no network, no git."""

    def __init__(self, hass: HomeAssistant, entry) -> None:
        super().__init__(hass, _LOGGER, config_entry=entry, name=DOMAIN, update_interval=timedelta(days=1))

    async def _async_update_data(self) -> Installed:
        root = Path(self.hass.config.path("custom_components"))
        reports, manifests = await self.hass.async_add_executor_job(logic.scan_installed, root)
        return Installed(reports, manifests)
```

`__init__.py`:

```python
"""Customs: risk scores for custom integrations, and an audit of each pending update."""

from __future__ import annotations

from dataclasses import dataclass

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv, issue_registry as ir
from homeassistant.helpers.device_registry import DeviceEntry
from homeassistant.helpers.typing import ConfigType

from .const import DOMAIN
from .coordinator import InstalledCoordinator
from .services import async_setup_services
from .updates import UpdateAuditor

PLATFORMS = [Platform.SENSOR]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


@dataclass
class CustomsData:
    installed: InstalledCoordinator
    auditor: UpdateAuditor


type CustomsConfigEntry = ConfigEntry[CustomsData]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    async_setup_services(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: CustomsConfigEntry) -> bool:
    installed = InstalledCoordinator(hass, entry)
    await installed.async_config_entry_first_refresh()
    auditor = UpdateAuditor(hass, entry, installed)
    entry.runtime_data = CustomsData(installed, auditor)
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    await auditor.async_start()
    return True


async def async_unload_entry(hass: HomeAssistant, entry: CustomsConfigEntry) -> bool:
    entry.runtime_data.auditor.async_stop()
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def async_remove_entry(hass: HomeAssistant, entry: CustomsConfigEntry) -> None:
    registry = ir.async_get(hass)
    for domain, issue_id in list(registry.issues):
        if domain == DOMAIN:
            ir.async_delete_issue(hass, DOMAIN, issue_id)


async def async_remove_config_entry_device(hass: HomeAssistant, entry: CustomsConfigEntry, device: DeviceEntry) -> bool:
    installed = entry.runtime_data.installed.data.manifests
    return not any(i[0] == DOMAIN and i[1] in installed for i in device.identifiers)
```

Write `updates.py` and `services.py` as stubs first (`UpdateAuditor` with `async_start` and `async_stop` doing nothing, `async_setup_services` doing nothing) so this task's tests run. Tasks 8 and 10 fill them in.

**Tests** (`tests_ha/test_init.py`): a fixture that writes a fake integration under `hass.config.path("custom_components")` (the phcc `hass` fixture has a temporary config dir), then sets up the entry.

```python
import json
from pathlib import Path

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs.const import CONF_THRESHOLD, DOMAIN


def write_integration(hass, domain: str, code: bytes, repo: str = "owner/repo") -> None:
    folder = Path(hass.config.path("custom_components")) / domain
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {"domain": domain, "name": domain.title(), "documentation": f"https://github.com/{repo}"}
    (folder / "manifest.json").write_bytes(json.dumps(manifest).encode())
    (folder / "__init__.py").write_bytes(code)


@pytest.fixture
async def entry(hass):
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: 15})
    entry.add_to_hass(hass)
    return entry


async def test_setup_scores_each_installed_integration(hass, entry):
    write_integration(hass, "risky", b"import os\nos.system('x')\n")
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert "risky" in entry.runtime_data.installed.data.reports


async def test_setup_with_nothing_installed(hass, entry):
    assert await hass.config_entries.async_setup(entry.entry_id)
    assert entry.runtime_data.installed.data.reports == {}
```

Note: the phcc fixture may already place `custom_components/customs` on the import path through `enable_custom_integrations`; the scan sees whatever folders exist under the test config dir, and `customs` itself is not there. Assert on named domains only.

Run `HA_PYTEST tests_ha`, then commit `"Score the installed integrations"`.

### Task 8: the update auditor and its Repairs

**Files:**
- Modify: `custom_components/customs/updates.py`
- Test: `tests_ha/test_updates.py`

Behaviour (each line gets a test pair):

1. At start, if `shutil.which("git")` is None: create issue `git_missing` (warning, not fixable) and audit nothing. Else delete that issue.
2. After HA has started (`async_at_started`) plus 60 s (`async_call_later`), evaluate every `update.*` entity whose registry platform is in `UPDATE_PLATFORMS`. From then on, listen to `EVENT_STATE_CHANGED` for such entities.
3. Evaluate one entity: read `release_url`, `installed_version`, `latest_version`. Map to a domain with `logic.match_domain`. When the state is not `on` or no domain matches: forget that domain and delete `risky_update_<domain>`.
4. When the state is `on`: key `repo|installed|latest`. A cached report is applied at once. Otherwise queue an audit. One `asyncio.Lock` serialises audits; an in-flight set drops duplicates.
5. An audit runs `logic.audit_update` in the executor. On success: cache the dict, save the `Store`, apply. On `GitError`, `OSError` or `ValueError`: status `failed` with the message (first 200 characters), a warning logged once per (domain, message), and a re-evaluation of the entity after `RETRY_AFTER`. A GitHub rate limit is an `OSError` here; 6 hours is longer than the hourly reset, so no special case is needed.
6. Apply: `raises_repair(score, threshold)` creates `risky_update_<domain>` with `severity=logic.issue_severity(level)`, `is_fixable=False`, `learn_more_url=release_url`, `translation_key="risky_update"`, `translation_placeholders=logic.repair_placeholders(...)`; otherwise deletes it. Then `async_dispatcher_send(hass, SIGNAL_UPDATES)`.

Skeleton:

```python
from __future__ import annotations

import asyncio
import logging
import shutil
from dataclasses import dataclass

from homeassistant.const import EVENT_STATE_CHANGED, STATE_ON
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers import entity_registry as er, issue_registry as ir
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store
from ha_customs.gittree import GitError

from . import logic
from .const import CONF_GITHUB_TOKEN, CONF_THRESHOLD, DEFAULT_THRESHOLD, DOMAIN, RETRY_AFTER, SIGNAL_UPDATES, UPDATE_PLATFORMS

_LOGGER = logging.getLogger(__name__)
STARTUP_DELAY = 60


@dataclass
class Pending:
    entity_id: str
    repo: str
    installed: str
    latest: str
    release_url: str
    status: str = "pending"  # pending, audited, failed
    report: dict | None = None
    error: str | None = None


class UpdateAuditor:
    def __init__(self, hass: HomeAssistant, entry, installed) -> None:
        self.hass, self.entry, self.installed = hass, entry, installed
        self.pending: dict[str, Pending] = {}  # by domain
        self._store: Store[dict] = Store(hass, 1, f"{DOMAIN}.audits")
        self._cache: dict[str, dict] = {}
        self._lock = asyncio.Lock()
        self._in_flight: set[str] = set()
        self._warned: set[tuple[str, str]] = set()
        self._unsubs: list = []

    @property
    def threshold(self) -> int:
        return int(self.entry.options.get(CONF_THRESHOLD, DEFAULT_THRESHOLD))

    async def async_start(self) -> None: ...
    @callback
    def async_stop(self) -> None: ...
    @callback
    def _evaluate(self, entity_id: str) -> None: ...
    async def _audit(self, domain: str, key: str) -> None: ...
    @callback
    def _apply(self, domain: str) -> None: ...
```

Fill in the methods following points 1 to 6. Use `self.entry.async_create_background_task(...)` for `_audit`, so unloading cancels it. Load the `Store` in `async_start` and keep only keys still pending when saving (`async_delay_save(lambda: {...}, 10)`), so the cache stays bounded. `async_stop` cancels listeners and timers.

**Tests** (`tests_ha/test_updates.py`). Patch `custom_components.customs.logic.audit_update` (no network), patch `shutil.which` for the git cases, register a fake update entity in the entity registry with `platform="marketplace"`, set its state with `hass.states.async_set`, and advance time with `async_fire_time_changed` past `STARTUP_DELAY`.

```python
from datetime import timedelta
from unittest.mock import patch

from homeassistant.helpers import entity_registry as er, issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_fire_time_changed

from custom_components.customs.const import CONF_THRESHOLD, DOMAIN

from .test_init import write_integration

URL = "https://github.com/owner/repo/releases/tag/v2"


def report(score: int, level: str = "low") -> dict:
    findings = [{"severity": "HIGH", "rule_id": "EXEC001", "message": "runs a shell"}] if score else []
    return {"schema_version": 1, "kind": "diff", "score": score, "level": level, "findings": findings}


async def started(hass, score: int, state: str = "on", installed: str = "v1", threshold: int = 15):
    write_integration(hass, "thing", b"")
    er.async_get(hass).async_get_or_create("update", "marketplace", "123", suggested_object_id="thing_update")
    hass.states.async_set("update.thing_update", state, {
        "installed_version": installed, "latest_version": "v2", "release_url": URL})
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: threshold})
    entry.add_to_hass(hass)
    with patch("custom_components.customs.logic.audit_update", return_value=report(score, "medium")) as audit, \
         patch("custom_components.customs.updates.shutil.which", return_value="/usr/bin/git"):
        assert await hass.config_entries.async_setup(entry.entry_id)
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=61))
        await hass.async_block_till_done()
    return entry, audit


async def test_risky_update_raises_a_repair(hass):
    _, audit = await started(hass, score=15)
    audit.assert_called_once_with("owner/repo", "v1", "v2", None)
    issue = ir.async_get(hass).async_get_issue(DOMAIN, "risky_update_thing")
    assert issue is not None and issue.learn_more_url == URL


async def test_update_below_threshold_raises_nothing(hass):
    await started(hass, score=14)
    assert ir.async_get(hass).async_get_issue(DOMAIN, "risky_update_thing") is None
```

More pairs to write the same way:
- installed (state turns `off` with `installed_version == latest_version`) deletes the issue; an unrelated attribute change keeps it;
- skipped (state `off`, `skipped_version == "v2"`) deletes it;
- superseded (`latest_version` becomes `v3`) audits `v1 -> v3` and replaces the placeholders;
- second evaluation of the same key does not call `audit_update` again (cache); a different key does;
- `audit_update` raising `OSError("rate limited")` leaves no issue and status `failed`; a later success raises the issue;
- `shutil.which` returning None creates `git_missing` and calls nothing; returning a path deletes it;
- an update entity with platform `mqtt` is ignored; `hacs` and `marketplace` are both audited;
- a `release_url` that matches no installed manifest audits nothing.

Run `HA_PYTEST tests_ha`, then commit `"Audit pending updates and raise a Repair when they are risky"`.

### Task 9: options take effect

**Test** (`tests_ha/test_config_flow.py`, append): set up as in Task 8 with score 14 and threshold 15 (no issue), then run the options flow with threshold 10. The entry reloads (`OptionsFlowWithReload`), the cached report is applied without a new audit (`audit_update` not called again), and the issue appears. Negative: options flow with threshold 20 on a score-15 setup removes the issue.

Implementation should need nothing beyond Task 8 (the cache survives the reload through the `Store`). If the test shows otherwise, fix the auditor, not the test. Commit `"The threshold option re-evaluates from the cache"`.

### Task 10: sensors

**Files:**
- Create: `custom_components/customs/sensor.py`
- Test: `tests_ha/test_sensor.py`

- `RiskScore(CoordinatorEntity[InstalledCoordinator], SensorEntity)`: `translation_key="risk_score"`, `has_entity_name=True`, `state_class=SensorStateClass.MEASUREMENT`, `unique_id=f"{domain}_risk_score"`, value `report["score"]`, attributes `level` and `findings` (count).
- `UpdateRisk(SensorEntity)`: `translation_key="update_risk"`, `unique_id=f"{domain}_update_risk"`, listens to `SIGNAL_UPDATES` (`async_dispatcher_connect` in `async_added_to_hass`). Value: the audited score, else `None` (`unknown`). Attributes: `status` (`none`, `pending`, `audited`, `failed`), `from_version`, `to_version`, `error`. It stays available: HA drops the attributes of an unavailable entity, and the failure cause must stay visible. This replaces "unavailable" in the design.
- Both share `DeviceInfo(identifiers={(DOMAIN, domain)}, name=manifest.get("name", domain), entry_type=DeviceEntryType.SERVICE, manufacturer="ha-customs")`.
- `async_setup_entry` adds entities for the domains present, then, on each coordinator update, adds those for new domains and removes the devices of vanished ones (`device_registry.async_update_device(device.id, remove_config_entry_id=entry.entry_id)`).

Test pairs: entities exist with the right values / none for a folder without a manifest; a new folder appears after `coordinator.async_refresh()` / a removed folder's device is gone; Update risk reads `unknown` with status `none` when nothing is pending / the score with status `audited` after Task 8's flow; `failed` keeps the `error` attribute visible.

Commit `"Risk sensors per installed integration"`.

### Task 11: the `customs.scan` service

**Files:**
- Create: `custom_components/customs/services.yaml`, fill in `custom_components/customs/services.py`
- Test: `tests_ha/test_services.py`

`services.yaml`:

```yaml
scan:
  fields:
    domain:
      required: false
      selector:
        text:
```

`services.py`:

```python
from __future__ import annotations

import voluptuous as vol
from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse, callback
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv

from .const import DOMAIN

SCHEMA = vol.Schema({vol.Optional("domain"): cv.string})


@callback
def async_setup_services(hass: HomeAssistant) -> None:
    async def scan(call: ServiceCall) -> ServiceResponse:
        entries = hass.config_entries.async_loaded_entries(DOMAIN)
        if not entries:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="scan_failed",
                                     translation_placeholders={"error": "not set up"})
        data = entries[0].runtime_data
        await data.installed.async_refresh()
        if not data.installed.last_update_success:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="scan_failed",
                                     translation_placeholders={"error": str(data.installed.last_exception)})
        reports = data.installed.data.reports
        wanted = call.data.get("domain")
        if wanted is not None and wanted not in reports:
            raise ServiceValidationError(translation_domain=DOMAIN, translation_key="unknown_domain",
                                         translation_placeholders={"domain": wanted})
        if not call.return_response:
            return None
        keep = [wanted] if wanted else sorted(reports)
        updates = {d: p.report for d, p in data.auditor.pending.items() if p.report and d in keep}
        return {"integrations": {d: reports[d] for d in keep}, "updates": updates}

    hass.services.async_register(DOMAIN, "scan", scan, schema=SCHEMA, supports_response=SupportsResponse.OPTIONAL)
```

Check that `async_loaded_entries` exists in the pinned HA (`grep -n "def async_loaded_entries" $(python -c "import homeassistant,os;print(os.path.dirname(homeassistant.__file__))")/config_entries.py` inside the container). If it does not, filter `async_entries(DOMAIN)` on `state is ConfigEntryState.LOADED`.

Test pairs: response contains every installed domain and each report validates against `src/ha_customs/report.schema.json` (jsonschema) / `domain` filter returns one; unknown domain raises `ServiceValidationError` / known domain does not; call without `return_response` returns None and still refreshes.

Commit `"customs.scan service"`.

---

## Part C: CI, docs, delivery

### Task 12: CI jobs for the integration

**Files:** Modify `.github/workflows/ci.yml`

Add three jobs, keeping the existing ones:
- `hassfest`: `actions/checkout` then `home-assistant/actions/hassfest@master`.
- `hacs`: `hacs/action@main` with `category: integration`. HACS also requires repository topics: `gh repo edit dasimon135/ha-customs --add-topic home-assistant,homeassistant,hacs,integration,security` (outward action: ask David first).
- `integration-tests`: Python 3.14, `pip install -r requirements_test.txt -e .`, `python -m pytest tests_ha -q`.

Also add `custom_components` to the existing ruff step: `ruff check src tests custom_components tests_ha`.

Commit `"CI: hassfest, HACS and the integration tests"`.

### Task 13: README and changelog of the design

- README: a "Home Assistant integration" section (what it shows, the threshold, no LLM and why, git requirement, what it does not audit: cards and themes), and remove the integration from the Roadmap.
- Design doc: amend the three points this plan corrected (platform `marketplace` or `hacs`; `unknown` plus `status` instead of `unavailable`; git time limit added).

Commit `"Document the Home Assistant integration"`.

### Task 14: verification on the real Home Assistant (with David)

Nothing below is done without David's agreement at each step.

1. Full local verification: library suite, `HA_PYTEST tests_ha`, ruff. Use @superpowers:verification-before-completion.
2. Home Assistant installs `requirements` with pip at setup, and `ha-customs==0.2.0` is not on PyPI yet. Ask David to choose, and record the choice:
   - (a) publish library 0.2.0 to PyPI first (the library is already tested on its own; the rule "test on HA before publishing" then applies to the integration release);
   - (b) for the test only, set the requirement in the deployed copy to the branch archive, `"ha-customs @ https://github.com/dasimon135/ha-customs/archive/<full SHA>.zip"` (needs the branch pushed). Never commit that line: hassfest rejects it.
3. Copy `custom_components/customs/` to `H:\custom_components\customs\` (shared HA: take the `ha-core` lock per the session-coordination hooks), restart HA, add the integration.
4. Check: one device per installed custom integration, Risk score values consistent with `ha-customs scan` run on the same folders from the host.
5. Real Repair: needs a pending update. Ask David which integration may be downgraded through HACS (this touches production), or wait for the next real release of one of his integrations.
6. Then: PR, merge, tag `v0.2.0`, GitHub release (triggers PyPI), HACS custom repository test.
