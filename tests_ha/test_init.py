import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs.const import CONF_THRESHOLD, DOMAIN

from .common import write_integration


@pytest.fixture
async def entry(hass):
    entry = MockConfigEntry(domain=DOMAIN, options={CONF_THRESHOLD: 15})
    entry.add_to_hass(hass)
    return entry


async def test_setup_scores_each_installed_integration(hass, entry):
    write_integration(hass, "risky", b"import os\nos.system('x')\n")
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    reports = entry.runtime_data.installed.data.reports
    assert reports["risky"]["score"] > 0


async def test_setup_with_nothing_installed(hass, entry):
    assert await hass.config_entries.async_setup(entry.entry_id)
    assert entry.runtime_data.installed.data.reports == {}


async def test_unload_and_remove_clear_the_issues(hass, entry):
    from homeassistant.helpers import issue_registry as ir

    assert await hass.config_entries.async_setup(entry.entry_id)
    ir.async_create_issue(hass, DOMAIN, "risky_update_x", is_fixable=False, severity=ir.IssueSeverity.WARNING,
                          translation_key="risky_update")
    ir.async_create_issue(hass, "other", "keep_me", is_fixable=False, severity=ir.IssueSeverity.WARNING,
                          translation_key="x")
    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert ir.async_get(hass).async_get_issue(DOMAIN, "risky_update_x") is None
    assert ir.async_get(hass).async_get_issue("other", "keep_me") is not None
