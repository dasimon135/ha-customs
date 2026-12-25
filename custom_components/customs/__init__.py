"""Customs: risk scores for custom integrations, and an audit of each pending update."""

from __future__ import annotations

from dataclasses import dataclass

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.device_registry import DeviceEntry
from homeassistant.helpers.typing import ConfigType

from .const import DOMAIN
from .coordinator import InstalledCoordinator
from .frontend import async_register_card
from .installs import InstallChecks
from .reviews import Reviews
from .services import async_setup_services
from .updates import UpdateAuditor

PLATFORMS = [Platform.SENSOR]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


@dataclass
class CustomsData:
    installed: InstalledCoordinator
    auditor: UpdateAuditor
    reviews: Reviews
    installs: InstallChecks


type CustomsConfigEntry = ConfigEntry[CustomsData]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    async_setup_services(hass)
    # Here rather than per entry: a dashboard that names the card must load even with no entry set up.
    await async_register_card(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: CustomsConfigEntry) -> bool:
    installed = InstalledCoordinator(hass, entry)
    await installed.async_load()
    installs = InstallChecks(hass, entry, installed)
    auditor = UpdateAuditor(hass, entry, installed, installs)
    reviews = Reviews(hass)
    await reviews.async_load()
    entry.runtime_data = CustomsData(installed, auditor, reviews, installs)
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    await installs.async_start()
    await auditor.async_start()
    installed.async_scan_once_started()
    return True


async def async_unload_entry(hass: HomeAssistant, entry: CustomsConfigEntry) -> bool:
    entry.runtime_data.auditor.async_stop()
    entry.runtime_data.installs.async_stop()
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def async_remove_entry(hass: HomeAssistant, entry: CustomsConfigEntry) -> None:
    registry = ir.async_get(hass)
    for domain, issue_id in list(registry.issues):
        if domain == DOMAIN:
            ir.async_delete_issue(hass, DOMAIN, issue_id)


async def async_remove_config_entry_device(hass: HomeAssistant, entry: CustomsConfigEntry, device: DeviceEntry) -> bool:
    """A device can be removed by hand once its integration is no longer installed."""
    installed = entry.runtime_data.installed.data.manifests
    return not any(i[0] == DOMAIN and i[1] in installed for i in device.identifiers)
