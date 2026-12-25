"""Home Assistant waits for the setup of every integration: the scan, which takes long, must not be part of it."""

import json
import shutil
from pathlib import Path
from unittest.mock import patch

import pytest
from homeassistant.const import EVENT_HOMEASSISTANT_STARTED, STATE_UNAVAILABLE
from homeassistant.core import CoreState
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs import logic
from custom_components.customs.const import DOMAIN

from .common import settle, write_integration

RISKY = b"import os\nos.system('x')\n"


@pytest.fixture
def scan():
    with patch("custom_components.customs.logic.scan_installed", wraps=logic.scan_installed) as scan:
        yield scan


def score(hass, domain: str = "thing"):
    return hass.states.get(er.async_get(hass).async_get_entity_id("sensor", DOMAIN, f"{domain}_risk_score"))


def device(hass, domain: str = "thing"):
    found = dr.async_get(hass).async_get_devices(identifiers={(DOMAIN, domain)})
    return found[0] if found else None


async def boot(hass) -> MockConfigEntry:
    """Customs set up while Home Assistant starts."""
    hass.set_state(CoreState.starting)
    entry = MockConfigEntry(domain=DOMAIN)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await settle(hass)
    return entry


async def finish_boot(hass) -> None:
    hass.set_state(CoreState.running)
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STARTED)
    await settle(hass)


async def reboot(hass, entry) -> None:
    assert await hass.config_entries.async_unload(entry.entry_id)
    hass.set_state(CoreState.starting)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await settle(hass)


async def test_the_scan_waits_for_home_assistant_to_be_started(hass, scan):
    write_integration(hass, "thing", RISKY)
    await boot(hass)
    assert not scan.called
    assert score(hass).state == STATE_UNAVAILABLE  # never scored: no made-up number
    assert device(hass).name == "Thing"
    await finish_boot(hass)
    assert scan.call_count == 1
    assert int(score(hass).state) > 0


async def test_setup_on_a_running_system_scans_at_once(hass, scan):
    write_integration(hass, "thing", RISKY)
    entry = MockConfigEntry(domain=DOMAIN)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await settle(hass)
    assert scan.call_count == 1 and int(score(hass).state) > 0


async def test_the_last_score_is_shown_until_the_scan(hass, scan):
    write_integration(hass, "thing", RISKY)
    entry = await boot(hass)
    await finish_boot(hass)
    before = score(hass)
    await reboot(hass, entry)
    assert scan.call_count == 1
    assert score(hass).state == before.state and score(hass).attributes == before.attributes


async def test_no_score_is_kept_for_an_integration_updated_since(hass, scan):
    write_integration(hass, "thing", RISKY)
    write_integration(hass, "same", RISKY)
    entry = await boot(hass)
    await finish_boot(hass)
    manifest = Path(hass.config.path("custom_components")) / "thing" / "manifest.json"
    manifest.write_text(json.dumps(json.loads(manifest.read_text()) | {"version": "2.0"}))
    await reboot(hass, entry)
    assert score(hass).state == STATE_UNAVAILABLE
    assert int(score(hass, "same").state) > 0
    assert device(hass).sw_version == "2.0"
    await finish_boot(hass)
    assert int(score(hass).state) > 0


async def test_no_score_is_kept_from_other_rules(hass, scan):
    write_integration(hass, "thing", RISKY)
    entry = await boot(hass)
    await finish_boot(hass)
    with patch("custom_components.customs.coordinator.__version__", "0.0.0"):
        await reboot(hass, entry)
    assert score(hass).state == STATE_UNAVAILABLE


async def test_a_folder_removed_while_stopped_loses_its_device_before_the_scan(hass, scan):
    write_integration(hass, "thing", RISKY)
    write_integration(hass, "kept", b"")
    entry = await boot(hass)
    await finish_boot(hass)
    shutil.rmtree(Path(hass.config.path("custom_components")) / "thing")
    await reboot(hass, entry)
    assert scan.call_count == 1
    assert device(hass) is None and device(hass, "kept") is not None


async def test_a_stored_file_of_another_shape_is_ignored(hass, scan, hass_storage):
    write_integration(hass, "thing", RISKY)
    hass_storage["customs.scans"] = {"version": 1, "key": "customs.scans",
                                     "data": {"tool": None, "integrations": ["?"]}}
    await boot(hass)
    await finish_boot(hass)
    assert int(score(hass).state) > 0


async def test_unloading_before_the_start_cancels_the_scan(hass, scan):
    entry = await boot(hass)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await finish_boot(hass)
    assert not scan.called
