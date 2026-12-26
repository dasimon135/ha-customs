from pathlib import Path
from unittest.mock import patch

from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs.const import CONF_THRESHOLD, DOMAIN, RETRY_AFTER
from custom_components.customs.updates import STARTUP_DELAY

from .common import (
    URL,
    folder,
    issue,
    report,
    set_update,
    settle,
    started,
    write_integration,
)

# Repair raised at the threshold, not below it


async def test_risky_update_raises_a_repair(hass, audit, git):
    await started(hass)
    audit.assert_called_once_with("owner/repo", "v1", "v2", None, {"thing": folder(hass, "thing")})
    found = issue(hass)
    assert found is not None and found.learn_more_url == URL
    assert found.severity is ir.IssueSeverity.WARNING
    assert found.translation_placeholders["score"] == "15"
    assert found.translation_placeholders["compare_url"] == "https://github.com/owner/repo/compare/v1...v2"
    assert found.translation_placeholders["details"] == ""


async def test_repair_names_new_capabilities_and_what_was_not_read(hass, audit, git):
    audit.return_value = report(15) | {"capabilities_added": ["native_code"], "coverage": {
        "complete": False, "python_read": 1, "not_read": [], "javascript": 1, "binaries": 0, "release_zip": None,
        "dependencies_checked": False}}
    await started(hass)
    details = issue(hass).translation_placeholders["details"]
    assert "`native_code` (loads native or compiled code)" in details and "1 JavaScript/HTML file(s)" in details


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
    audit.assert_called_with("owner/repo", "v1", "v3", None, {"thing": folder(hass, "thing")})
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


def _stored(hass_storage, report_):
    hass_storage[f"{DOMAIN}.audits"] = {"version": 1, "minor_version": 1, "key": f"{DOMAIN}.audits",
                                        "data": {"owner/repo|v1|v2": report_}}


async def test_audit_cached_by_another_version_of_the_tool_is_run_again(hass, hass_storage, audit, git):
    """New rules must reach the updates already pending: an audit from older rules is not reused."""
    _stored(hass_storage, report(0) | {"tool": {"name": "ha-customs", "version": "0.0.1"}})
    await started(hass)
    audit.assert_called_once()
    assert issue(hass) is not None  # the fresh audit scores 15, the stale one 0


async def test_audit_cached_by_this_version_is_reused(hass, hass_storage, audit, git):
    _stored(hass_storage, report(15))
    await started(hass)
    audit.assert_not_called()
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


async def test_unexpected_audit_error_is_a_failure_not_a_pending_audit(hass, audit, git, caplog):
    """An audit that raised something unforeseen must not stay "pending" forever, without a retry."""
    audit.side_effect = RuntimeError("analyser bug")
    entry = await started(hass)
    pending = entry.runtime_data.auditor.pending["thing"]
    assert issue(hass) is None
    assert pending.status == "failed" and pending.error == "RuntimeError: analyser bug"
    assert "Traceback" in caplog.text  # a bug of ours: the log must allow reporting it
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


async def test_update_of_an_integration_with_linked_sub_integrations_is_audited(hass, audit, git):
    # Spook links its sub integrations, whose manifests name the same repository, into custom_components/.
    root = Path(hass.config.path("custom_components"))
    write_integration(hass, "thing", b"")
    write_integration(hass, "thing/integrations/sub", b"")
    (root / "sub").symlink_to(root / "thing" / "integrations" / "sub", target_is_directory=True)
    entry = await started(hass)
    audit.assert_called_once_with("owner/repo", "v1", "v2", None, {"thing": folder(hass, "thing")})
    assert issue(hass) is not None
    assert sorted(entry.runtime_data.installed.data.reports) == ["thing"]


async def test_update_of_a_repository_installed_twice_says_so(hass, audit, git, caplog):
    caplog.set_level("DEBUG", logger="custom_components.customs")
    write_integration(hass, "other", b"")  # same repository as "thing"
    await started(hass)
    audit.assert_not_called()
    assert "matches several installed integrations (other, thing)" in caplog.text


async def test_update_of_an_unknown_repository_says_so(hass, audit, git, caplog):
    caplog.set_level("DEBUG", logger="custom_components.customs")
    await started(hass, url="https://github.com/someone/else/releases/tag/v2")
    assert "someone/else matches no installed integration" in caplog.text


async def test_update_matching_no_folder_is_kept_for_the_diagnostics(hass, audit, git):
    entry = await started(hass, url="https://github.com/someone/else/releases/tag/v2")
    assert entry.runtime_data.auditor.unmatched == {"update.thing_update": {
        "repo": "someone/else", "reason": "no_matching_folder", "from_version": "v1", "to_version": "v2"}}
    set_update(hass, state="off", installed="v2", latest="v2")
    await settle(hass)
    assert entry.runtime_data.auditor.unmatched == {}
