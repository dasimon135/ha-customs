"""Check that what was installed is what was audited.

An audit reads the new version from GitHub, and the install downloads it again later: a tag can move and a
release asset can be replaced in between. Each audit leaves the fingerprints of the files that can run; once
that version is installed, and at every scan after that, the folder is compared with them. Local and read-only.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.storage import Store

from . import logic
from .const import DOMAIN, SIGNAL_INSTALLS

_LOGGER = logging.getLogger(__name__)
KEPT = 2  # audited versions remembered per integration, besides the installed one


def issue_id(domain: str) -> str:
    return f"install_differs_{domain}"


def _key(repo: str, version: str) -> str:
    return f"{repo.lower()}|{version}"


class InstallChecks:
    def __init__(self, hass: HomeAssistant, entry, installed) -> None:
        self.hass, self.entry, self.installed = hass, entry, installed
        self.results: dict[str, dict[str, Any]] = {}  # by domain, only for a version that was audited
        self._store: Store[dict] = Store(hass, 1, f"{DOMAIN}.installs")
        self._audited: dict[str, dict[str, dict[str, str]]] = {}  # domain -> repo|version -> fingerprints
        self._current: dict[str, tuple[str, str]] = {}  # domain -> (repo, installed version)
        self._lock = asyncio.Lock()
        self._unsub: CALLBACK_TYPE | None = None

    async def async_start(self) -> None:
        self._audited = await self._store.async_load() or {}
        self._unsub = self.installed.async_add_listener(self._on_scan)

    @callback
    def async_stop(self) -> None:
        if self._unsub:
            self._unsub()
            self._unsub = None

    async def async_remember(self, domain: str, repo: str, version: str, files: dict[str, str]) -> None:
        """An audit read `version`: these are the files it vouches for."""
        kept = self._audited.setdefault(domain, {})
        key = _key(repo, version)
        kept.pop(key, None)
        kept[key] = files
        current = _key(*self._current[domain]) if domain in self._current else None
        for old in [k for k in kept if k != current][:-KEPT]:
            del kept[old]
        self._audited = {d: v for d, v in self._audited.items() if d in self.installed.data.manifests}
        await self._store.async_save(self._audited)
        if key == current:
            self._schedule(domain)  # installed while it was being audited

    @callback
    def async_follow(self, domain: str, repo: str, version: str, busy: bool) -> None:
        """What the update entity says is installed. `busy`: HACS is writing the folder."""
        if busy:
            self._current.pop(domain, None)  # checked again once it is done, even for the same version
        elif self._current.get(domain) != (repo, version):
            self._current[domain] = (repo, version)
            self._schedule(domain)

    @callback
    def _on_scan(self) -> None:
        for domain in {*self._current, *self.results}:
            if domain not in self.installed.data.manifests:
                self._current.pop(domain, None)
                self._set(domain, None)
            elif domain in self._current:
                self._schedule(domain)

    @callback
    def _schedule(self, domain: str) -> None:
        self.entry.async_create_background_task(self.hass, self._check(domain), f"{DOMAIN} install check {domain}")

    async def _check(self, domain: str) -> None:
        async with self._lock:
            target = self._current.get(domain)
            if target is None:
                return
            result = None
            files = self._audited.get(domain, {}).get(_key(*target))
            if files is not None:
                folder = Path(self.hass.config.path("custom_components")) / domain
                try:
                    result = await self.hass.async_add_executor_job(logic.check_install, files, folder)
                except OSError as exc:
                    _LOGGER.warning("Cannot compare %s with its audit: %s", domain, exc)
            if self._current.get(domain) == target:  # else an install started meanwhile
                self._set(domain, result and {"repo": target[0], "version": target[1], **result})

    @callback
    def _set(self, domain: str, result: dict[str, Any] | None) -> None:
        if result is None:
            self.results.pop(domain, None)
        else:
            self.results[domain] = result
        if result and result["status"] == "different":
            name = self.installed.data.manifests.get(domain, {}).get("name") or domain
            ir.async_create_issue(
                self.hass, DOMAIN, issue_id(domain), is_fixable=False, severity=ir.IssueSeverity.WARNING,
                translation_key="install_differs",
                translation_placeholders=logic.install_placeholders(result, str(name)),
            )
        else:
            ir.async_delete_issue(self.hass, DOMAIN, issue_id(domain))
        async_dispatcher_send(self.hass, SIGNAL_INSTALLS)
