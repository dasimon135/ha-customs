import json
from pathlib import Path

import jsonschema
import pytest
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.setup import async_setup_component
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs.const import CONF_THRESHOLD, DOMAIN

from .common import report, started, write_integration

SCHEMA = json.loads((Path(__file__).parents[1] / "src" / "ha_customs" / "report.schema.json").read_bytes())


async def setup(hass) -> MockConfigEntry:
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: 15})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def scan(hass, **data):
    return await hass.services.async_call(DOMAIN, "scan", data, blocking=True, return_response=True)


async def test_scan_returns_every_installed_integration_in_schema_v1(hass):
    write_integration(hass, "one", b"import os\nos.system('x')\n")
    write_integration(hass, "two", b"")
    await setup(hass)
    response = await scan(hass)
    assert sorted(response["integrations"]) == ["one", "two"]
    for one in response["integrations"].values():
        jsonschema.validate(one, SCHEMA)
    assert response["updates"] == {}


async def test_scan_of_one_domain_returns_only_it(hass):
    write_integration(hass, "one", b"")
    write_integration(hass, "two", b"")
    await setup(hass)
    response = await scan(hass, domain="two")
    assert list(response["integrations"]) == ["two"]


async def test_scan_of_an_unknown_domain_is_refused(hass):
    write_integration(hass, "one", b"")
    await setup(hass)
    with pytest.raises(ServiceValidationError) as err:
        await scan(hass, domain="nope")
    assert err.value.translation_key == "unknown_domain"


async def test_scan_without_response_still_rescans(hass):
    entry = await setup(hass)
    write_integration(hass, "late", b"")
    assert await hass.services.async_call(DOMAIN, "scan", {}, blocking=True) is None
    assert "late" in entry.runtime_data.installed.data.reports


async def test_scan_returns_the_audited_update(hass, audit, git):
    await started(hass)
    response = await scan(hass)
    assert response["updates"] == {"thing": report(15)}
    assert await scan(hass, domain="thing") == response


async def test_scan_before_any_entry_is_set_up_fails(hass):
    assert await async_setup_component(hass, DOMAIN, {})
    with pytest.raises(HomeAssistantError) as err:
        await scan(hass)
    assert err.value.translation_key == "scan_failed"
