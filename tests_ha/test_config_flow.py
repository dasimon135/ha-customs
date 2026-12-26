from homeassistant import config_entries
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs.const import (
    CONF_GITHUB_TOKEN,
    CONF_THRESHOLD,
    DEFAULT_THRESHOLD,
    DOMAIN,
)
from custom_components.customs.updates import STARTUP_DELAY

from .common import folder, issue, report, set_update, settle, started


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


async def change_threshold(hass, entry, threshold: int) -> None:
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.options.async_configure(result["flow_id"], {CONF_THRESHOLD: threshold})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await reloaded(hass)


async def reloaded(hass) -> None:
    """Let the reload set up its startup timer before the clock jumps past it.

    Firing the time first passes on a slow disk and fails on a fast one (CI): the timer
    is scheduled after the jump and never fires.
    """
    await hass.async_block_till_done()
    await settle(hass, STARTUP_DELAY + 1)


async def test_lower_threshold_raises_the_repair_from_the_cache(hass, audit, git):
    audit.return_value = report(14)
    entry = await started(hass)
    assert issue(hass) is None
    await change_threshold(hass, entry, 10)
    assert entry.options[CONF_THRESHOLD] == 10
    assert issue(hass) is not None
    audit.assert_called_once()  # no new audit


async def test_higher_threshold_clears_the_repair(hass, audit, git):
    entry = await started(hass)
    assert issue(hass) is not None
    await change_threshold(hass, entry, 20)
    assert issue(hass) is None
    audit.assert_called_once()


async def test_github_token_option_reaches_the_audit(hass, audit, git):
    entry = await started(hass)
    result = await hass.config_entries.options.async_init(entry.entry_id)
    await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_THRESHOLD: 15, CONF_GITHUB_TOKEN: "tok"})
    await reloaded(hass)
    assert entry.options[CONF_GITHUB_TOKEN] == "tok"
    set_update(hass, latest="v3", url="https://github.com/owner/repo/releases/tag/v3")
    await settle(hass)
    audit.assert_called_with("owner/repo", "v1", "v3", "tok", {"thing": folder(hass, "thing")})
