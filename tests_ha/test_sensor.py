import shutil
from pathlib import Path

from homeassistant.const import STATE_UNKNOWN
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs import async_remove_config_entry_device
from custom_components.customs.const import CONF_THRESHOLD, DOMAIN

from .common import set_update, settle, started, write_integration


def entity_id(hass, domain: str, kind: str) -> str | None:
    return er.async_get(hass).async_get_entity_id("sensor", DOMAIN, f"{domain}_{kind}")


def device(hass, domain: str):
    found = dr.async_get(hass).async_get_devices(identifiers={(DOMAIN, domain)})
    return found[0] if found else None


async def setup(hass) -> MockConfigEntry:
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: 15})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


# Risk score


async def test_risk_score_of_an_installed_integration(hass):
    write_integration(hass, "risky", b"import os\nos.system('x')\n")
    await setup(hass)
    state = hass.states.get(entity_id(hass, "risky", "risk_score"))
    assert int(state.state) > 0
    assert state.attributes["level"] in ("low", "medium", "high") and state.attributes["findings"] >= 1
    assert state.attributes["state_class"] == "measurement"
    assert device(hass, "risky").name == "Risky"
    assert device(hass, "risky").entry_type is dr.DeviceEntryType.SERVICE


async def test_folder_without_manifest_gets_no_entity(hass):
    (Path(hass.config.path("custom_components")) / "bare").mkdir(parents=True)
    await setup(hass)
    assert entity_id(hass, "bare", "risk_score") is None
    assert device(hass, "bare") is None


# Devices follow what is installed


async def test_new_folder_appears_at_the_next_scan(hass):
    entry = await setup(hass)
    write_integration(hass, "late", b"")
    await entry.runtime_data.installed.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get(entity_id(hass, "late", "risk_score")).state.isdigit()


async def test_removed_folder_loses_its_device_at_the_next_scan(hass):
    write_integration(hass, "gone", b"")
    write_integration(hass, "kept", b"")
    entry = await setup(hass)
    shutil.rmtree(Path(hass.config.path("custom_components")) / "gone")
    await entry.runtime_data.installed.async_refresh()
    await hass.async_block_till_done()
    assert device(hass, "gone") is None and entity_id(hass, "gone", "risk_score") is None
    assert device(hass, "kept") is not None


async def test_device_left_from_a_previous_run_is_removed_at_setup(hass):
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: 15})
    entry.add_to_hass(hass)
    dr.async_get(hass).async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, "old")})
    write_integration(hass, "kept", b"")
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert device(hass, "old") is None
    assert device(hass, "kept") is not None


async def test_removing_a_device_by_hand_only_once_uninstalled(hass):
    write_integration(hass, "kept", b"")
    entry = await setup(hass)
    stale = dr.async_get(hass).async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, "old")})
    assert await async_remove_config_entry_device(hass, entry, stale)
    assert not await async_remove_config_entry_device(hass, entry, device(hass, "kept"))


# Update risk


async def test_update_risk_is_unknown_when_nothing_is_pending(hass):
    write_integration(hass, "thing", b"")
    await setup(hass)
    state = hass.states.get(entity_id(hass, "thing", "update_risk"))
    assert state.state == STATE_UNKNOWN
    assert state.attributes["status"] == "none"


async def test_update_risk_shows_the_audited_score(hass, audit, git):
    await started(hass)
    state = hass.states.get(entity_id(hass, "thing", "update_risk"))
    assert state.state == "15"
    assert state.attributes["status"] == "audited"
    assert (state.attributes["from_version"], state.attributes["to_version"]) == ("v1", "v2")


async def test_failed_audit_keeps_its_cause_visible(hass, audit, git):
    audit.side_effect = OSError("rate limited")
    await started(hass)
    state = hass.states.get(entity_id(hass, "thing", "update_risk"))
    assert state.state == STATE_UNKNOWN
    assert state.attributes["status"] == "failed" and state.attributes["error"] == "rate limited"


async def test_update_of_a_repository_installed_twice_is_shown_as_not_audited(hass, audit, git):
    write_integration(hass, "other", b"")  # same repository as "thing"
    await started(hass)
    audit.assert_not_called()
    for domain in ("thing", "other"):
        state = hass.states.get(entity_id(hass, domain, "update_risk"))
        assert state.state == STATE_UNKNOWN
        assert (state.attributes["status"], state.attributes["reason"]) == ("not_audited", "ambiguous")
    set_update(hass, state="off", installed="v2", latest="v2")
    await settle(hass)
    assert hass.states.get(entity_id(hass, "other", "update_risk")).attributes["status"] == "none"


async def test_update_without_a_release_tag_is_shown_as_not_audited(hass, audit, git):
    await started(hass, url="https://github.com/owner/repo")
    audit.assert_not_called()
    state = hass.states.get(entity_id(hass, "thing", "update_risk"))
    assert (state.attributes["status"], state.attributes["reason"]) == ("not_audited", "no_release_url")


async def test_update_that_can_be_audited_again_is_audited(hass, audit, git):
    await started(hass, url="https://github.com/owner/repo")
    set_update(hass)  # the release URL now names the tag: same versions, auditable
    await settle(hass)
    audit.assert_called_once_with("owner/repo", "v1", "v2", None)
    assert hass.states.get(entity_id(hass, "thing", "update_risk")).attributes["status"] == "audited"
