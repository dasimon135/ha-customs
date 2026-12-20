"""Marking an installed integration as reviewed, and what the card reads from the sensors."""

import pytest
from homeassistant.exceptions import ServiceValidationError
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs.const import CONF_THRESHOLD, DOMAIN

from .common import ENTITY, report, started, write_integration

RISKY = b"import os\nos.system('x')\n"


def state(hass, domain: str, kind: str = "risk_score"):
    entity_id = er.async_get(hass).async_get_entity_id("sensor", DOMAIN, f"{domain}_{kind}")
    return hass.states.get(entity_id)


async def setup(hass) -> MockConfigEntry:
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: 15})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def call(hass, service: str, **data):
    response = service == "report"
    return await hass.services.async_call(DOMAIN, service, data, blocking=True, return_response=response)


async def test_risk_score_says_whether_it_needs_a_review(hass):
    write_integration(hass, "risky", RISKY)
    write_integration(hass, "clean", b"")
    await setup(hass)
    risky = state(hass, "risky").attributes
    assert risky["review"] == "pending"
    assert risky["integration"] == "risky"
    assert risky["capabilities"] == ["process_exec"]
    assert state(hass, "clean").attributes["review"] == "not_needed"


async def test_a_review_survives_a_restart(hass):
    write_integration(hass, "risky", RISKY)
    entry = await setup(hass)
    await call(hass, "mark_reviewed", domain="risky")
    await hass.async_block_till_done()
    assert state(hass, "risky").attributes["review"] == "reviewed"
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert state(hass, "risky").attributes["review"] == "reviewed"


async def test_a_reviewed_integration_that_changes_comes_back(hass):
    write_integration(hass, "risky", RISKY)
    await setup(hass)
    await call(hass, "mark_reviewed", domain="risky")
    write_integration(hass, "risky", RISKY + b"import subprocess\nsubprocess.run('y')\n")
    await call(hass, "scan")
    await hass.async_block_till_done()
    assert state(hass, "risky").attributes["review"] == "changed"


async def test_clearing_a_review(hass):
    write_integration(hass, "risky", RISKY)
    await setup(hass)
    await call(hass, "mark_reviewed", domain="risky")
    await call(hass, "clear_review", domain="risky")
    await hass.async_block_till_done()
    assert state(hass, "risky").attributes["review"] == "pending"


@pytest.mark.parametrize("service", ["mark_reviewed", "clear_review"])
async def test_a_review_of_an_unknown_domain_is_refused(hass, service):
    await setup(hass)
    with pytest.raises(ServiceValidationError) as err:
        await call(hass, service, domain="nope")
    assert err.value.translation_key == "unknown_domain"


async def test_report_returns_the_last_scan_without_scanning_again(hass):
    write_integration(hass, "one", RISKY)
    await setup(hass)
    write_integration(hass, "late", b"")
    response = await call(hass, "report")
    assert list(response["integrations"]) == ["one"]
    assert response["integrations"]["one"]["findings"]
    assert list((await call(hass, "report", domain="one"))["integrations"]) == ["one"]


async def test_update_risk_carries_what_the_card_acts_on(hass, audit, git):
    await started(hass)
    attributes = state(hass, "thing", "update_risk").attributes
    assert attributes["integration"] == "thing"
    assert attributes["update_entity"] == ENTITY
    assert attributes["risky"] is True
    assert attributes["compare_url"] == "https://github.com/owner/repo/compare/v1...v2"
    assert attributes["capabilities_added"] == []


async def test_an_update_below_the_threshold_is_not_risky(hass, audit, git):
    audit.return_value = report(5, "low")
    await started(hass)
    assert state(hass, "thing", "update_risk").attributes["risky"] is False
