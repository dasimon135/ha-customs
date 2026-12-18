from __future__ import annotations

from homeassistant.core import HomeAssistant, callback


class UpdateAuditor:
    """Audits each pending HACS update of an installed custom integration."""

    def __init__(self, hass: HomeAssistant, entry, installed) -> None:
        self.hass, self.entry, self.installed = hass, entry, installed
        self.pending: dict = {}

    async def async_start(self) -> None:
        return None

    @callback
    def async_stop(self) -> None:
        return None
