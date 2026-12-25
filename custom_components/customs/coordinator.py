"""What is installed under custom_components/, scored by ha-customs. Local only: no network, no git."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from ha_customs import __version__

from . import logic
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)


@dataclass
class Installed:
    reports: dict[str, dict] = field(default_factory=dict)  # schema v1 reports, by domain
    manifests: dict[str, dict] = field(default_factory=dict)


class InstalledCoordinator(DataUpdateCoordinator[Installed]):
    """Scores what is installed under custom_components/. Local only: no network, no git.

    A scan takes up to a minute on a small system, and Home Assistant waits for the setup of every
    integration: the setup reads the manifests only, and the scan runs once Home Assistant has started.
    """

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(hass, _LOGGER, config_entry=entry, name=DOMAIN, update_interval=timedelta(days=1))
        self._root = Path(hass.config.path("custom_components"))
        self._store: Store[dict] = Store(hass, 1, f"{DOMAIN}.scans")

    async def async_load(self) -> None:
        """What is installed now, with the scores of the last scan where they still stand: same rules, and
        same manifest, so same version."""
        try:
            manifests = await self.hass.async_add_executor_job(logic.read_manifests, self._root)
        except OSError as exc:
            raise ConfigEntryNotReady(f"Cannot read {self._root}: {exc}") from exc
        stored = await self._store.async_load() or {}
        last = stored["integrations"] if stored.get("tool") == __version__ else {}
        self.data = Installed(
            {d: last[d]["report"] for d, m in manifests.items() if d in last and last[d]["manifest"] == m}, manifests)

    @callback
    def async_scan_once_started(self) -> None:
        """At once when Home Assistant is already running."""
        @callback
        def scan(hass: HomeAssistant) -> None:
            self.config_entry.async_create_background_task(hass, self.async_refresh(), f"{DOMAIN} scan")

        self.config_entry.async_on_unload(async_at_started(self.hass, scan))

    async def _async_update_data(self) -> Installed:
        reports, manifests = await self.hass.async_add_executor_job(logic.scan_installed, self._root)
        await self._store.async_save({"tool": __version__, "integrations": {
            d: {"manifest": manifests[d], "report": report} for d, report in reports.items()}})
        return Installed(reports, manifests)
