"""Audit each pending HACS update of an installed custom integration, and raise a Repair when it is risky.

Audits clone from GitHub: they run in the executor, one at a time, after Home Assistant has started.
A failed audit raises no Repair: the risk is unknown, and false alarms teach people to ignore real ones.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from homeassistant.const import EVENT_STATE_CHANGED, STATE_ON
from homeassistant.core import (
    CALLBACK_TYPE,
    Event,
    EventStateChangedData,
    HomeAssistant,
    callback,
)
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store

from ha_customs import __version__
from ha_customs.gittree import GitError

from . import logic
from .const import (
    CONF_GITHUB_TOKEN,
    CONF_THRESHOLD,
    DEFAULT_THRESHOLD,
    DOMAIN,
    RETRY_AFTER,
    SIGNAL_UPDATES,
    UPDATE_PLATFORMS,
)
from .installs import InstallChecks

_LOGGER = logging.getLogger(__name__)
STARTUP_DELAY = 60  # seconds after Home Assistant has started: HACS publishes all its states at once
ISSUE_GIT_MISSING = "git_missing"


def issue_id(domain: str) -> str:
    return f"risky_update_{domain}"


@dataclass
class Pending:
    entity_id: str
    repo: str
    installed: str
    latest: str
    release_url: str
    status: str = "pending"  # pending, audited, failed, not_audited
    report: dict | None = None
    error: str | None = None
    reason: str | None = None  # why not_audited: ambiguous, no_release_url

    @property
    def key(self) -> str:
        return f"{self.repo.lower()}|{self.installed}|{self.latest}"


@callback
def _is_update(event_data: Any) -> bool:
    return event_data["entity_id"].startswith("update.")


class UpdateAuditor:
    def __init__(self, hass: HomeAssistant, entry, installed, installs: InstallChecks) -> None:
        self.hass, self.entry, self.installed, self.installs = hass, entry, installed, installs
        self.pending: dict[str, Pending] = {}  # by domain
        self._store: Store[dict] = Store(hass, 1, f"{DOMAIN}.audits")
        self._cache: dict[str, dict] = {}  # diff reports by Pending.key
        self._lock = asyncio.Lock()
        self._in_flight: set[str] = set()
        self._warned: set[tuple[str, str]] = set()
        self._domains: dict[str, set[str]] = {}  # update entity -> the domains it was matched to
        # Pending updates of the update platforms that no installed folder matches: shown in the diagnostics.
        self.unmatched: dict[str, dict[str, str | None]] = {}
        self._retries: dict[str, CALLBACK_TYPE] = {}  # by domain
        self._unsubs: list[CALLBACK_TYPE] = []

    @property
    def threshold(self) -> int:
        return int(self.entry.options.get(CONF_THRESHOLD, DEFAULT_THRESHOLD))

    async def async_start(self) -> None:
        if await self.hass.async_add_executor_job(shutil.which, "git") is None:
            ir.async_create_issue(self.hass, DOMAIN, ISSUE_GIT_MISSING, is_fixable=False,
                                  severity=ir.IssueSeverity.WARNING, translation_key=ISSUE_GIT_MISSING)
            return
        ir.async_delete_issue(self.hass, DOMAIN, ISSUE_GIT_MISSING)
        stored = await self._store.async_load() or {}
        # An audit made by other rules says nothing about what these rules find: new rules must also reach
        # the updates that were already pending when ha-customs itself was updated.
        self._cache = {key: report for key, report in stored.items()
                       if isinstance(report, dict) and (report.get("tool") or {}).get("version") == __version__}
        self._unsubs.append(async_at_started(self.hass, self._on_started))

    @callback
    def async_stop(self) -> None:
        for unsub in (*self._unsubs, *self._retries.values()):
            unsub()
        self._unsubs.clear()
        self._retries.clear()

    @callback
    def _on_started(self, hass: HomeAssistant) -> None:
        self._unsubs.append(async_call_later(hass, STARTUP_DELAY, self._begin))

    @callback
    def _begin(self, _now: datetime) -> None:
        self._unsubs.append(self.hass.bus.async_listen(EVENT_STATE_CHANGED, self._on_state_changed,
                                                       event_filter=_is_update))
        for entity_id in self.hass.states.async_entity_ids("update"):
            self._evaluate(entity_id)

    @callback
    def _on_state_changed(self, event: Event[EventStateChangedData]) -> None:
        self._evaluate(event.data["entity_id"])

    @callback
    def _evaluate(self, entity_id: str) -> None:
        registered = er.async_get(self.hass).async_get(entity_id)
        if registered is None or registered.platform not in UPDATE_PLATFORMS:
            return
        state = self.hass.states.get(entity_id)
        attrs = state.attributes if state else {}
        target = logic.release_target(attrs.get("release_url"))
        repo = target[0] if target else logic.release_repo(attrs.get("release_url"))
        hits = logic.matching_domains(repo, self.installed.data.manifests) if repo else []
        installed, latest = attrs.get("installed_version"), attrs.get("latest_version")
        if len(hits) == 1 and installed:
            self.installs.async_follow(hits[0], repo, str(installed), bool(attrs.get("in_progress")))
        self.unmatched.pop(entity_id, None)
        if state is None or state.state != STATE_ON or not installed or not latest:
            self._forget(entity_id)  # installed or skipped
            return
        if not hits:
            # No sensor to show it on: the diagnostics list it.
            _LOGGER.debug("%s: %s matches no installed integration, not audited", entity_id, repo)
            self.unmatched[entity_id] = {"repo": repo, "reason": "no_matching_folder" if repo else "no_release_url",
                                         "from_version": str(installed), "to_version": str(latest)}
            self._forget(entity_id)
            return
        self._forget(entity_id, keep=set(hits))
        self._domains[entity_id] = set(hits)
        if len(hits) > 1 or target is None:
            if len(hits) > 1:
                # Auditing one of them would be a guess: the report would be shown for the wrong folder.
                _LOGGER.debug("%s: %s matches several installed integrations (%s), not audited",
                              entity_id, repo, ", ".join(hits))
            reason = "ambiguous" if len(hits) > 1 else "no_release_url"
            for domain in hits:
                self.pending[domain] = Pending(entity_id, repo, str(installed), str(latest),
                                               str(attrs.get("release_url")), status="not_audited", reason=reason)
                self._apply(domain)
            return

        domain = hits[0]
        new = Pending(entity_id, repo, str(installed), str(latest), attrs["release_url"])
        current = self.pending.get(domain)
        if current and current.key == new.key and current.status in ("pending", "audited"):
            return  # an unrelated attribute changed
        self.pending[domain] = new
        if (cached := self._cache.get(new.key)) is not None:
            new.status, new.report = "audited", cached
        elif new.key not in self._in_flight:
            self._in_flight.add(new.key)
            self.entry.async_create_background_task(self.hass, self._audit(domain, new), f"{DOMAIN} audit {new.key}")
        self._apply(domain)

    @callback
    def _forget(self, entity_id: str, keep: set[str] | None = None) -> None:
        """Drop what `entity_id` showed on the folders it no longer applies to (all but `keep`)."""
        for domain in self._domains.pop(entity_id, set()) - (keep or set()):
            self.pending.pop(domain, None)
            if unsub := self._retries.pop(domain, None):
                unsub()
            self._apply(domain)

    async def _audit(self, domain: str, audited: Pending) -> None:
        token = self.entry.options.get(CONF_GITHUB_TOKEN) or None
        folders = {domain: Path(self.hass.config.path("custom_components")) / domain}
        try:
            async with self._lock:
                report = await self.hass.async_add_executor_job(
                    logic.audit_update, audited.repo, audited.installed, audited.latest, token, folders)
        except (GitError, OSError, ValueError) as exc:
            self._failed(domain, audited, str(exc)[:200])
            return
        except Exception as exc:  # noqa: BLE001 - any failure must end the audit, never hang it
            # A bug of ours, or content the library still chokes on: left "pending", the update would never
            # be retried and would never raise a Repair. A failure is retried, and the trace can be reported.
            self._failed(domain, audited, f"{exc.__class__.__name__}: {exc}"[:200], exc)
            return
        finally:
            self._in_flight.discard(audited.key)
        # Kept apart: they outlive the pending update, and are no part of the report.
        files = report.pop("fingerprints", {}).get(domain)
        self._cache[audited.key] = report
        keep = {p.key for p in self.pending.values()} | {audited.key}
        # Saved at once, not delayed: changing an option reloads the entry, and the cache must survive it.
        await self._store.async_save({k: v for k, v in self._cache.items() if k in keep})
        if files:
            await self.installs.async_remember(domain, audited.repo, audited.latest, files)
        current = self.pending.get(domain)
        if current and current.key == audited.key:
            current.status, current.report, current.error = "audited", report, None
            self._apply(domain)

    @callback
    def _failed(self, domain: str, audited: Pending, message: str, unexpected: Exception | None = None) -> None:
        current = self.pending.get(domain)
        if not current or current.key != audited.key:
            return  # superseded while it ran
        current.status, current.error = "failed", message
        if (domain, message) not in self._warned:
            self._warned.add((domain, message))
            _LOGGER.warning("Cannot audit the update of %s from %s to %s: %s",
                            domain, audited.installed, audited.latest, message, exc_info=unexpected)
        if unsub := self._retries.pop(domain, None):
            unsub()

        @callback
        def retry(_now: datetime) -> None:
            self._retries.pop(domain, None)
            self._evaluate(audited.entity_id)

        self._retries[domain] = async_call_later(self.hass, RETRY_AFTER, retry)
        self._apply(domain)

    @callback
    def _apply(self, domain: str) -> None:
        p = self.pending.get(domain)
        if p and p.report is not None and logic.raises_repair(p.report["score"], self.threshold):
            name = self.installed.data.manifests.get(domain, {}).get("name") or domain
            ir.async_create_issue(
                self.hass, DOMAIN, issue_id(domain),
                is_fixable=False,
                severity=ir.IssueSeverity(logic.issue_severity(p.report["level"])),
                learn_more_url=p.release_url,
                translation_key="risky_update",
                translation_placeholders=logic.repair_placeholders(p.report, str(name), p.installed, p.latest, p.repo),
            )
        else:
            ir.async_delete_issue(self.hass, DOMAIN, issue_id(domain))
        async_dispatcher_send(self.hass, SIGNAL_UPDATES)
