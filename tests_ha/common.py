"""Helpers shared by the integration tests. Nothing here touches the network."""

import json
from datetime import timedelta
from pathlib import Path

from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
)

from custom_components.customs.const import CONF_THRESHOLD, DOMAIN
from custom_components.customs.updates import STARTUP_DELAY
from ha_customs import __version__

URL = "https://github.com/owner/repo/releases/tag/v2"
ENTITY = "update.thing_update"
ISSUE = "risky_update_thing"


def folder(hass, domain: str) -> Path:
    return Path(hass.config.path("custom_components")) / domain


def write_integration(hass, domain: str, code: bytes, repo: str = "owner/repo") -> None:
    folder = Path(hass.config.path("custom_components")) / domain
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {"domain": domain, "name": domain.title(), "documentation": f"https://github.com/{repo}"}
    (folder / "manifest.json").write_bytes(json.dumps(manifest).encode())
    (folder / "__init__.py").write_bytes(code)


def report(score: int, level: str = "medium") -> dict:
    findings = [{"severity": "HIGH", "rule_id": "EXEC001", "message": "runs a shell"}] if score else []
    return {"schema_version": 1, "kind": "diff", "tool": {"name": "ha-customs", "version": __version__},
            "score": score, "level": level, "findings": findings}


def set_update(hass, state="on", installed="v1", latest="v2", url=URL, **extra):
    hass.states.async_set(ENTITY, state, {
        "installed_version": installed, "latest_version": latest, "release_url": url, **extra})


async def settle(hass, seconds: float = 0) -> None:
    if seconds:
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=seconds))
    await hass.async_block_till_done(wait_background_tasks=True)


async def started(hass, platform: str = "marketplace", threshold: int = 15, **state) -> MockConfigEntry:
    """One installed integration, `thing`, with a pending update v1 -> v2, audited."""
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
