"""Watermarks, counters and reported events, kept as Prefect variables."""
import json
from dataclasses import dataclass
from datetime import datetime, timedelta

import requests

FIRST, LONGEST = timedelta(hours=24), timedelta(days=7)


class StoreError(Exception):
    pass


@dataclass(frozen=True)
class Window:
    """Events with start < end time <= end."""
    start: datetime
    end: datetime
    note: str | None = None

    def contains(self, at: datetime) -> bool:
        return self.start < at <= self.end


def window(watermark: datetime | None, now: datetime) -> Window:
    if watermark is None:
        return Window(now - FIRST, now)
    if now - watermark > LONGEST:
        return Window(now - LONGEST, now,
                      f"last reported {watermark:%Y-%m-%d %H:%M} UTC; the window is cut to 7 days")
    return Window(watermark, now)


def _name(kind: str, key: str) -> str:
    return f"maintenance__{kind}__{key.replace('.', '__')}"


class CursorStore:
    def __init__(self, get, set):
        self._get, self._set = get, set

    def watermark(self, key: str) -> datetime | None:
        value = self._get(_name("watermark", key))
        return datetime.fromisoformat(value) if value else None

    def set_watermark(self, key: str, at: datetime) -> None:
        self._set(_name("watermark", key), at.isoformat())

    def seen(self, key: str) -> list | None:
        value = self._get(_name("seen", key))
        return json.loads(value) if value else None

    def set_seen(self, key: str, seen: list) -> None:
        self._set(_name("seen", key), json.dumps(seen))

    def withheld_nights(self, key: str) -> int:
        return int(self._get(_name("withheld", key)) or 0)

    def set_withheld_nights(self, key: str, nights: int) -> None:
        self._set(_name("withheld", key), str(nights))


def rest_store(api_url: str, timeout: int = 10) -> CursorStore:
    """Plain HTTP, not the Prefect SDK: its calls can hang for minutes when the server is gone."""
    def call(method, path, missing_ok=False, **kwargs):
        try:
            reply = requests.request(method, api_url.rstrip("/") + path, timeout=timeout, **kwargs)
        except requests.RequestException as exc:
            raise StoreError(type(exc).__name__) from None
        if reply.status_code == 404 and missing_ok:
            return None
        if reply.status_code >= 300:
            raise StoreError(f"HTTP {reply.status_code}")
        return reply

    def get(name):
        reply = call("GET", f"/variables/name/{name}", missing_ok=True)
        return None if reply is None else reply.json()["value"]

    def set(name, value):
        if call("PATCH", f"/variables/name/{name}", missing_ok=True, json={"value": value}) is None:
            call("POST", "/variables/", json={"name": name, "value": value})

    return CursorStore(get, set)
