from datetime import timedelta
from unittest.mock import patch

import pytest
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
)

from custom_components.customs.const import CONF_THRESHOLD, DOMAIN, RETRY_AFTER
from custom_components.customs.updates import STARTUP_DELAY

from .test_init import write_integration

URL = "https://github.com/owner/repo/releases/tag/v2"
ENTITY = "update.thing_update"
ISSUE = "risky_update_thing"


def report(score: int, level: str = "medium") -> dict:
    findings = [{"severity": "HIGH", "rule_id": "EXEC001", "message": "runs a shell"}] if score else []
    return {"schema_version": 1, "kind": "diff", "score": score, "level": level, "findings": findings}


def set_update(hass, state="on", installed="v1", latest="v2", url=URL, **extra):
    hass.states.async_set(ENTITY, state, {
        "installed_version": installed, "latest_version": latest, "release_url": url, **extra})


async def settle(hass, seconds: float = 0) -> None:
    if seconds:
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=seconds))
    await hass.async_block_till_done(wait_background_tasks=True)


@pytest.fixture
def audit():
    with patch("custom_components.customs.logic.audit_update", return_value=report(15)) as audit:
        yield audit


@pytest.fixture
def git():
    with patch("custom_components.customs.updates.shutil.which", return_value="/usr/bin/git") as which:
        yield which


async def started(hass, platform: str = "marketplace", threshold: int = 15, **state) -> MockConfigEntry:
    write_integration(hass, "thing", b"")
    er.async_get(hass).async_get_or_create("update", platform, "123", suggested_object_id="thing_update")
    set_update(hass, **state)
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: threshold})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await settle(hass, STARTUP_DELAY + 1)
    return entry


def issue(hass):
    return ir.async_get(hass).async_get_issue(DOMAIN, ISSUE)


# Repair raised at the threshold, not below it


async def test_risky_update_raises_a_repair(hass, audit, git):
    await started(hass)
    audit.assert_called_once_with("owner/repo", "v1", "v2", None)
    found = issue(hass)
    assert found is not None and found.learn_more_url == URL
    assert found.severity is ir.IssueSeverity.WARNING
    assert found.translation_placeholders["score"] == "15"


async def test_update_below_threshold_raises_nothing(hass, audit, git):
    audit.return_value = report(14)
    entry = await started(hass)
    assert issue(hass) is None
    assert entry.runtime_data.auditor.pending["thing"].status == "audited"


async def test_high_level_is_an_error(hass, audit, git):
    audit.return_value = report(40, "high")
    await started(hass)
    assert issue(hass).severity is ir.IssueSeverity.ERROR


async def test_nothing_is_audited_before_the_startup_delay(hass, audit, git):
    write_integration(hass, "thing", b"")
    er.async_get(hass).async_get_or_create("update", "marketplace", "123", suggested_object_id="thing_update")
    set_update(hass)
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: 15})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await settle(hass, STARTUP_DELAY - 5)
    audit.assert_not_called()
    await settle(hass, STARTUP_DELAY + 1)
    audit.assert_called_once()


async def test_hostile_finding_is_neutralised_in_the_repair(hass, audit, git):
    hostile = report(15)
    hostile["findings"] = [{"severity": "HIGH", "rule_id": "EXEC001", "message": "[click](https://evil.example) @x"}]
    audit.return_value = hostile
    await started(hass)
    findings = issue(hass).translation_placeholders["findings"]
    assert "](" not in findings.replace("\\](", "") and "@x" not in findings


async def test_plain_finding_reads_as_is_in_the_repair(hass, audit, git):
    await started(hass)
    assert issue(hass).translation_placeholders["findings"] == "- HIGH EXEC001: runs a shell"


# Cleared when installed, skipped or superseded


async def test_installed_update_clears_the_repair(hass, audit, git):
    await started(hass)
    set_update(hass, state="off", installed="v2", latest="v2")
    await settle(hass)
    assert issue(hass) is None


async def test_unrelated_attribute_change_keeps_the_repair(hass, audit, git):
    await started(hass)
    set_update(hass, in_progress=False, title="Thing")
    await settle(hass)
    assert issue(hass) is not None
    audit.assert_called_once()


async def test_skipped_update_clears_the_repair(hass, audit, git):
    await started(hass)
    set_update(hass, state="off", skipped_version="v2")
    await settle(hass)
    assert issue(hass) is None


async def test_superseded_update_is_audited_again(hass, audit, git):
    await started(hass)
    audit.return_value = report(30)
    set_update(hass, latest="v3", url="https://github.com/owner/repo/releases/tag/v3")
    await settle(hass)
    audit.assert_called_with("owner/repo", "v1", "v3", None)
    found = issue(hass)
    assert found.translation_placeholders["to_version"] == "v3"
    assert found.translation_placeholders["score"] == "30"
    assert found.learn_more_url.endswith("/v3")


# Cache


async def test_same_update_is_not_audited_twice(hass, audit, git):
    await started(hass)
    set_update(hass, state="off", installed="v2", latest="v2")
    await settle(hass)
    set_update(hass)  # back to v1 -> v2, already audited
    await settle(hass)
    audit.assert_called_once()
    assert issue(hass) is not None


async def test_cache_survives_a_reload(hass, audit, git):
    entry = await started(hass)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await settle(hass, STARTUP_DELAY + 1)
    audit.assert_called_once()
    assert issue(hass) is not None


# Failures


async def test_failed_audit_raises_no_repair_and_retries_later(hass, audit, git):
    audit.side_effect = OSError("rate limited")
    entry = await started(hass)
    pending = entry.runtime_data.auditor.pending["thing"]
    assert issue(hass) is None
    assert pending.status == "failed" and pending.error == "rate limited"
    audit.side_effect, audit.return_value = None, report(15)
    await settle(hass, STARTUP_DELAY + RETRY_AFTER + 2)
    assert audit.call_count == 2
    assert issue(hass) is not None


async def test_failed_audit_warns_once(hass, audit, git, caplog):
    audit.side_effect = OSError("rate limited")
    await started(hass)
    set_update(hass, title="change 1")
    await settle(hass)
    set_update(hass, title="change 2")
    await settle(hass)
    assert audit.call_count == 3  # each change of the entity retries
    assert caplog.text.count("rate limited") == 1


# git


async def test_git_missing_raises_a_repair_and_audits_nothing(hass, audit):
    with patch("custom_components.customs.updates.shutil.which", return_value=None):
        await started(hass)
    audit.assert_not_called()
    assert ir.async_get(hass).async_get_issue(DOMAIN, "git_missing") is not None


async def test_git_present_clears_the_git_repair(hass, audit, git):
    ir.async_create_issue(hass, DOMAIN, "git_missing", is_fixable=False, severity=ir.IssueSeverity.WARNING,
                          translation_key="git_missing")
    await started(hass)
    assert ir.async_get(hass).async_get_issue(DOMAIN, "git_missing") is None
    audit.assert_called_once()


# Which entities


async def test_other_update_platforms_are_ignored(hass, audit, git):
    await started(hass, platform="mqtt")
    audit.assert_not_called()


async def test_hacs_platform_is_audited(hass, audit, git):
    await started(hass, platform="hacs")
    audit.assert_called_once()


async def test_release_of_an_unknown_repository_is_not_audited(hass, audit, git):
    await started(hass, url="https://github.com/someone/else/releases/tag/v2")
    audit.assert_not_called()
    assert issue(hass) is None
