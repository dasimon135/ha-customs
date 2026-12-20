"""Two sensors per installed custom integration: the risk of its code, and the risk of its pending update.

Full reports stay out of the attributes, which the recorder would store: they come from customs.scan.
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import CustomsConfigEntry
from .const import DOMAIN, SIGNAL_UPDATES
from .coordinator import InstalledCoordinator
from .updates import UpdateAuditor


def device_info(domain: str, manifest: dict) -> DeviceInfo:
    version = manifest.get("version")
    return DeviceInfo(
        identifiers={(DOMAIN, domain)},
        name=str(manifest.get("name") or domain),
        entry_type=DeviceEntryType.SERVICE,
        manufacturer="ha-customs",
        sw_version=str(version) if version else None,
    )


async def async_setup_entry(
    hass: HomeAssistant, entry: CustomsConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    installed = entry.runtime_data.installed
    auditor = entry.runtime_data.auditor
    known: set[str] = set()

    @callback
    def follow_installed() -> None:
        """Add the entities of new folders; remove the devices of folders that are gone."""
        domains = set(installed.data.reports)
        if new := sorted(domains - known):
            known.update(new)
            async_add_entities(
                entity for d in new for entity in (RiskScore(installed, d), UpdateRisk(installed, auditor, d))
            )
        registry = dr.async_get(hass)
        for device in dr.async_entries_for_config_entry(registry, entry.entry_id):
            if not any(i[0] == DOMAIN and i[1] in domains for i in device.identifiers):
                known.difference_update(i[1] for i in device.identifiers if i[0] == DOMAIN)
                registry.async_remove_device(device.id)

    follow_installed()
    entry.async_on_unload(installed.async_add_listener(follow_installed))


class RiskScore(CoordinatorEntity[InstalledCoordinator], SensorEntity):
    _attr_has_entity_name = True
    _attr_translation_key = "risk_score"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: InstalledCoordinator, domain: str) -> None:
        super().__init__(coordinator)
        self._domain = domain
        self._attr_unique_id = f"{domain}_risk_score"
        self._attr_device_info = device_info(domain, coordinator.data.manifests.get(domain, {}))

    @property
    def _report(self) -> dict | None:
        return self.coordinator.data.reports.get(self._domain)

    @property
    def available(self) -> bool:
        return super().available and self._report is not None

    @property
    def native_value(self) -> int | None:
        return self._report["score"] if self._report else None

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        if not (report := self._report):
            return None
        # Whether every file that can run was read; a failed scan has no coverage, so not.
        return {"level": report["level"], "findings": len(report["findings"]),
                "coverage_complete": bool((report.get("coverage") or {}).get("complete"))}


class UpdateRisk(SensorEntity):
    """Score of what the pending update changes. Stays available: a failure's cause must stay visible."""

    _attr_has_entity_name = True
    _attr_translation_key = "update_risk"
    _attr_should_poll = False

    def __init__(self, installed: InstalledCoordinator, auditor: UpdateAuditor, domain: str) -> None:
        self._auditor = auditor
        self._domain = domain
        self._attr_unique_id = f"{domain}_update_risk"
        self._attr_device_info = device_info(domain, installed.data.manifests.get(domain, {}))

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(async_dispatcher_connect(self.hass, SIGNAL_UPDATES, self.async_write_ha_state))

    @property
    def native_value(self) -> int | None:
        pending = self._auditor.pending.get(self._domain)
        return pending.report["score"] if pending and pending.report else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        pending = self._auditor.pending.get(self._domain)
        if pending is None:
            return {"status": "none"}
        return {
            "status": pending.status,
            "from_version": pending.installed,
            "to_version": pending.latest,
            "error": pending.error,
            "reason": pending.reason,
        }
