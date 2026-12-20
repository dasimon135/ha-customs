"""customs.scan rescans and returns the reports (schema v1); customs.report returns the last scan without
scanning; customs.mark_reviewed and customs.clear_review record that a person looked at an integration."""

from __future__ import annotations

from typing import Any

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
REVIEW_SCHEMA = vol.Schema({vol.Required("domain"): cv.string})


def _data(hass: HomeAssistant) -> Any:
    entries = hass.config_entries.async_loaded_entries(DOMAIN)
    if not entries:
        raise HomeAssistantError(translation_domain=DOMAIN, translation_key="scan_failed",
                                 translation_placeholders={"error": "not set up"})
    return entries[0].runtime_data


def _known(reports: dict, domain: str | None) -> None:
    if domain is not None and domain not in reports:
        raise ServiceValidationError(translation_domain=DOMAIN, translation_key="unknown_domain",
                                     translation_placeholders={"domain": domain})


def _response(data: Any, wanted: str | None) -> dict:
    reports = data.installed.data.reports
    keep = [wanted] if wanted else sorted(reports)
    updates = {d: p.report for d, p in data.auditor.pending.items() if p.report and d in keep}
    return {"integrations": {d: reports[d] for d in keep}, "updates": updates}


@callback
def async_setup_services(hass: HomeAssistant) -> None:
    async def scan(call: ServiceCall) -> ServiceResponse:
        data = _data(hass)
        await data.installed.async_refresh()
        if not data.installed.last_update_success:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="scan_failed",
                                     translation_placeholders={"error": str(data.installed.last_exception)})
        wanted = call.data.get("domain")
        _known(data.installed.data.reports, wanted)
        return _response(data, wanted) if call.return_response else None

    async def report(call: ServiceCall) -> ServiceResponse:
        data = _data(hass)
        wanted = call.data.get("domain")
        _known(data.installed.data.reports, wanted)
        return _response(data, wanted)

    async def mark_reviewed(call: ServiceCall) -> None:
        data = _data(hass)
        domain = call.data["domain"]
        _known(data.installed.data.reports, domain)
        await data.reviews.async_mark(domain, data.installed.data.reports[domain])

    async def clear_review(call: ServiceCall) -> None:
        data = _data(hass)
        domain = call.data["domain"]
        _known(data.installed.data.reports, domain)
        await data.reviews.async_clear(domain)

    hass.services.async_register(DOMAIN, "scan", scan, schema=SCHEMA, supports_response=SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "report", report, schema=SCHEMA, supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, "mark_reviewed", mark_reviewed, schema=REVIEW_SCHEMA)
    hass.services.async_register(DOMAIN, "clear_review", clear_review, schema=REVIEW_SCHEMA)
