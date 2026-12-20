"""Installed integrations a person has looked at: they stay quiet until what was vouched for changes."""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from . import logic
from .const import DOMAIN, SIGNAL_REVIEWS


class Reviews:
    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass
        self._store: Store[dict] = Store(hass, 1, f"{DOMAIN}.reviews")
        self._reviews: dict[str, dict] = {}  # by domain: fingerprint, score, at

    async def async_load(self) -> None:
        stored = await self._store.async_load() or {}
        self._reviews = {d: r for d, r in stored.items() if isinstance(r, dict) and isinstance(r.get("fingerprint"), str)}

    def fingerprint(self, domain: str) -> str | None:
        review = self._reviews.get(domain)
        return review["fingerprint"] if review else None

    async def async_mark(self, domain: str, report: dict) -> None:
        self._reviews[domain] = {"fingerprint": logic.review_fingerprint(report), "score": report["score"],
                                 "at": dt_util.utcnow().isoformat()}
        await self._save()

    async def async_clear(self, domain: str) -> None:
        if self._reviews.pop(domain, None) is not None:
            await self._save()

    async def _save(self) -> None:
        # Saved at once, like the audit cache: a reload right after the click must not lose it.
        await self._store.async_save(self._reviews)
        async_dispatcher_send(self.hass, SIGNAL_REVIEWS)
