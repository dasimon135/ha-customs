"""customs.scan: rescan the installed integrations and return the reports, in report schema v1."""

from __future__ import annotations

import voluptuous as vol
from homeassistant.core import (
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
    callback,
)
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv

from .const import DOMAIN

SCHEMA = vol.Schema({vol.Optional("domain"): cv.string})


@callback
def async_setup_services(hass: HomeAssistant) -> None:
    async def scan(call: ServiceCall) -> ServiceResponse:
        entries = hass.config_entries.async_loaded_entries(DOMAIN)
        if not entries:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="scan_failed",
                                     translation_placeholders={"error": "not set up"})
        data = entries[0].runtime_data
        await data.installed.async_refresh()
        if not data.installed.last_update_success:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="scan_failed",
                                     translation_placeholders={"error": str(data.installed.last_exception)})
        reports = data.installed.data.reports
        wanted = call.data.get("domain")
        if wanted is not None and wanted not in reports:
            raise ServiceValidationError(translation_domain=DOMAIN, translation_key="unknown_domain",
                                         translation_placeholders={"domain": wanted})
        if not call.return_response:
            return None
        keep = [wanted] if wanted else sorted(reports)
        updates = {d: p.report for d, p in data.auditor.pending.items() if p.report and d in keep}
        return {"integrations": {d: reports[d] for d in keep}, "updates": updates}

    hass.services.async_register(DOMAIN, "scan", scan, schema=SCHEMA, supports_response=SupportsResponse.OPTIONAL)
