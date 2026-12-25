"""Two sensors per installed custom integration: the risk of its code, and the risk of its pending update.

Full reports stay out of the attributes, which the recorder would store: they come from customs.report.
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

from . import CustomsConfigEntry, logic
from .const import (
    CONF_THRESHOLD,
    DEFAULT_THRESHOLD,
    DOMAIN,
    SIGNAL_INSTALLS,
    SIGNAL_REVIEWS,
    SIGNAL_UPDATES,
)
from .coordinator import InstalledCoordinator
from .installs import InstallChecks
from .reviews import Reviews
from .updates import UpdateAuditor

# What only the card reads, and only as it is now: not worth a row in the recorder at every change.
CARD_ATTRIBUTES = frozenset({"integration", "capabilities", "update_entity", "compare_url", "capabilities_added"})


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
    reviews = entry.runtime_data.reviews
    installs = entry.runtime_data.installs
    known: set[str] = set()

    @callback
    def follow_installed() -> None:
        """Add the entities of new folders; remove the devices of folders that are gone."""
        domains = set(installed.data.manifests)
        if new := sorted(domains - known):
            known.update(new)
            async_add_entities(
                entity for d in new
                for entity in (RiskScore(installed, reviews, installs, d), UpdateRisk(installed, auditor, d))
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
    _unrecorded_attributes = CARD_ATTRIBUTES

    def __init__(self, coordinator: InstalledCoordinator, reviews: Reviews, installs: InstallChecks, domain: str) -> None:
        super().__init__(coordinator)
        self._installs = installs
        self._reviews = reviews
        self._domain = domain
        self._attr_unique_id = f"{domain}_risk_score"
        self._attr_device_info = device_info(domain, coordinator.data.manifests.get(domain, {}))

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        for signal in (SIGNAL_REVIEWS, SIGNAL_INSTALLS):
            self.async_on_remove(async_dispatcher_connect(self.hass, signal, self.async_write_ha_state))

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
        threshold = int(self.coordinator.config_entry.options.get(CONF_THRESHOLD, DEFAULT_THRESHOLD))
        return {"level": report["level"], "findings": len(report["findings"]),
                "coverage_complete": bool((report.get("coverage") or {}).get("complete")),
                "review": logic.review_state(report, threshold, self._reviews.fingerprint(self._domain)),
                "installed_files": self._installs.results.get(self._domain, {}).get("status", "not_checked"),
                "integration": self._domain, "capabilities": list(report.get("capabilities") or [])}


class UpdateRisk(SensorEntity):
    """Score of what the pending update changes. Stays available: a failure's cause must stay visible."""

    _attr_has_entity_name = True
    _attr_translation_key = "update_risk"
    _attr_should_poll = False
    _unrecorded_attributes = CARD_ATTRIBUTES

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
            return {"status": "none", "integration": self._domain}
        report = pending.report or {}
        try:
            compare = logic.compare_url(pending.repo, pending.installed, pending.latest)
        except ValueError:
            compare = None
        return {
            "status": pending.status,
            "from_version": pending.installed,
            "to_version": pending.latest,
            "error": pending.error,
            "reason": pending.reason,
            # The test of the Repair: the card shows what the Repairs page shows.
            "risky": bool(report) and logic.raises_repair(report["score"], self._auditor.threshold),
            "integration": self._domain,
            "update_entity": pending.entity_id,
            "compare_url": compare,
            "capabilities_added": list(report.get("capabilities_added") or []),
        }
