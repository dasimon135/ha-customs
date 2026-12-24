"""Diagnostics: what was scored, what was audited, and what could not be, for a bug report.

The GitHub token is redacted. Reports quote audited code: the file names below are untrusted text.
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant

from ha_customs import __version__

from . import CustomsConfigEntry
from .const import CONF_GITHUB_TOKEN


async def async_get_config_entry_diagnostics(hass: HomeAssistant, entry: CustomsConfigEntry) -> dict[str, Any]:
    installed = entry.runtime_data.installed.data
    auditor = entry.runtime_data.auditor
    return {
        "tool_version": __version__,
        "options": async_redact_data(dict(entry.options), {CONF_GITHUB_TOKEN}),
        "threshold": auditor.threshold,
        "installed": {
            domain: {"score": report["score"], "level": report["level"],
                     "capabilities": report.get("capabilities", []), "coverage": report.get("coverage")}
            for domain, report in sorted(installed.reports.items())
        },
        "updates": {
            domain: {"repo": p.repo, "from_version": p.installed, "to_version": p.latest, "status": p.status,
                     "reason": p.reason, "error": p.error, "score": p.report["score"] if p.report else None}
            for domain, p in sorted(auditor.pending.items())
        },
        "installs": dict(sorted(entry.runtime_data.installs.results.items())),
        "unmatched": dict(auditor.unmatched),
    }
