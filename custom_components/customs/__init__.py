"""Customs: risk scores for custom integrations, and an audit of each pending update."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    return True  # filled in by the installed-code coordinator


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    return True
