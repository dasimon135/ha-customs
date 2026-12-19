from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from . import logic
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)


@dataclass
class Installed:
    reports: dict[str, dict] = field(default_factory=dict)  # schema v1 reports, by domain
    manifests: dict[str, dict] = field(default_factory=dict)


class InstalledCoordinator(DataUpdateCoordinator[Installed]):
    """Scores what is installed under custom_components/. Local only: no network, no git."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(hass, _LOGGER, config_entry=entry, name=DOMAIN, update_interval=timedelta(days=1))

    async def _async_update_data(self) -> Installed:
        root = Path(self.hass.config.path("custom_components"))
        reports, manifests = await self.hass.async_add_executor_job(logic.scan_installed, root)
        return Installed(reports, manifests)
