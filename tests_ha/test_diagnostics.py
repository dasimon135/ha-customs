from pathlib import Path

from homeassistant.config_entries import ConfigEntry
from homeassistant.helpers import entity_registry as er

from custom_components.customs.const import CONF_GITHUB_TOKEN, CONF_THRESHOLD, DOMAIN
from custom_components.customs.diagnostics import async_get_config_entry_diagnostics
from ha_customs import __version__

from .common import settle, started, write_integration


async def diagnostics(hass, entry: ConfigEntry) -> dict:
    return await async_get_config_entry_diagnostics(hass, entry)


async def test_diagnostics_say_what_was_audited_and_what_was_not(hass, audit, git):
    entry = await started(hass)
    out = await diagnostics(hass, entry)
    assert out["tool_version"] == __version__ and out["threshold"] == 15
    thing = out["installed"]["thing"]
    assert thing["score"] == entry.runtime_data.installed.data.reports["thing"]["score"]
    assert thing["coverage"]["complete"] is True and thing["capabilities"] == []
    assert out["updates"]["thing"] == {"repo": "owner/repo", "from_version": "v1", "to_version": "v2",
                                       "status": "audited", "reason": None, "error": None, "score": 15}
    assert out["unmatched"] == {}


async def test_diagnostics_list_updates_no_folder_matches(hass, audit, git):
    entry = await started(hass, url="https://github.com/someone/else/releases/tag/v2")
    assert (await diagnostics(hass, entry))["unmatched"]["update.thing_update"]["repo"] == "someone/else"


async def test_diagnostics_never_show_the_github_token(hass, audit, git):
    entry = await started(hass)
    hass.config_entries.async_update_entry(entry, options={CONF_THRESHOLD: 15, CONF_GITHUB_TOKEN: "ghp_secret"})
    await settle(hass)
    out = await diagnostics(hass, entry)
    assert "ghp_secret" not in str(out) and out["options"][CONF_GITHUB_TOKEN] == "**REDACTED**"


async def test_risk_score_says_whether_everything_was_read(hass, audit, git):
    write_integration(hass, "carded", b"X = 1\n", repo="owner/carded")
    Path(hass.config.path("custom_components", "carded", "card.js")).write_text("x")  # never analysed
    await started(hass)
    registry = er.async_get(hass)
    complete = {d: hass.states.get(registry.async_get_entity_id("sensor", DOMAIN, f"{d}_risk_score"))
                .attributes["coverage_complete"] for d in ("thing", "carded")}
    assert complete == {"thing": True, "carded": False}
