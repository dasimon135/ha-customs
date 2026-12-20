"""Serve the Customs card and register it as a Lovelace resource.

The same channel as the cards of daikin_madoka and ha-dooya, for the same reason: Lovelace loads its own
resources and waits for them before it renders a card, while nothing waits for a frontend module URL. A
card handed to the module list fails in the Android companion app on every load (ha-rf-fan#44).
"""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any

from homeassistant.components.frontend import add_extra_js_url
from homeassistant.components.http import StaticPathConfig
from homeassistant.const import EVENT_HOMEASSISTANT_STARTED
from homeassistant.core import CoreState, HomeAssistant

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

CARD_URL = f"/{DOMAIN}/customs-card.js"
CARD_FILE = Path(__file__).parent / "frontend" / "customs-card.js"
_REGISTERED = f"{DOMAIN}_card_registered"


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]


async def async_register_card(hass: HomeAssistant) -> None:
    """Serve the card and get dashboards to load it. Once per run: a static path cannot be added twice."""
    if hass.data.get(_REGISTERED):
        return
    hass.data[_REGISTERED] = True
    # No cache headers: the ?v= below moves with the file, but a resource added by hand keeps its URL.
    await hass.http.async_register_static_paths([StaticPathConfig(CARD_URL, str(CARD_FILE), cache_headers=False)])
    url = f"{CARD_URL}?v={await hass.async_add_executor_job(_digest, CARD_FILE)}"
    if await async_register_resource(hass, url):
        return
    # Lovelace is not up yet, or not there. Try again once started, and only then fall back: two copies of
    # the card in one page race to define the element, and the loser cannot replace it.
    if hass.state is CoreState.running:
        _add_module_url(hass, url)
        return

    async def retry(_event: Any) -> None:
        if not await async_register_resource(hass, url):
            _add_module_url(hass, url)

    hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, retry)


def _add_module_url(hass: HomeAssistant, url: str) -> None:
    """The fallback, for YAML mode. Without the frontend there is no dashboard to load the card into."""
    if "frontend" in hass.config.components:
        add_extra_js_url(hass, url)


async def async_register_resource(hass: HomeAssistant, url: str) -> bool:
    """Register the card as a dashboard resource; True when it is. Storage mode only: in YAML mode the
    resources are the user's file."""
    from homeassistant.components.lovelace.const import LOVELACE_DATA, MODE_STORAGE
    from homeassistant.components.lovelace.resources import ResourceStorageCollection

    data = hass.data.get(LOVELACE_DATA)
    if data is None or data.resource_mode != MODE_STORAGE:
        return False
    resources = data.resources
    if not isinstance(resources, ResourceStorageCollection):
        return False
    # async_items() does not read the store and async_create_item() does: without this, a start where
    # Lovelace has not read its resources yet would add one more copy of the card at each restart.
    await resources.async_get_info()
    # Matched on the path: the query changes with the file, and a copy added by hand has another one.
    ours = [item for item in resources.async_items() if str(item.get("url", "")).split("?")[0] == CARD_URL]
    if not ours:
        await resources.async_create_item({"res_type": "module", "url": url})
        return True
    keep, *extras = ours
    if keep.get("url") != url:
        await resources.async_update_item(keep["id"], {"url": url})
    for extra in extras:
        await resources.async_delete_item(extra["id"])
        _LOGGER.warning("Removed a duplicate registration of the Customs card (%s)", extra.get("url"))
    return True
