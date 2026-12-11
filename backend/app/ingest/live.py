"""Live collector: polls this computer's Windows event logs and feeds new records into CUSTOS."""

import sys
import threading
import time
from datetime import datetime, timedelta, timezone

from app.database import SessionLocal
from app.ingest import windows
from app.ingest.store import store_events
from app.models import CollectorState

INTERVAL = 15  # seconds between polls
BACKFILL = timedelta(hours=24)  # how far back the first read goes


class Collector:
    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._wake = threading.Event()
        self.enabled = False
        self.channels: dict[str, dict] = {c: {"status": "idle", "detail": "", "collected": 0, "last_read": None} for c in windows.CHANNELS}

    @property
    def supported(self) -> bool:
        return sys.platform == "win32"

    def _get(self, db, key: str, default: str = "") -> str:
        row = db.get(CollectorState, key)
        return row.value if row else default

    def _set(self, db, key: str, value: str) -> None:
        row = db.get(CollectorState, key)
        if row:
            row.value = value
        else:
            db.add(CollectorState(key=key, value=value))

    def restore(self) -> None:
        """Resume the collector if it was on when the app last closed."""
        if not self.supported:
            return
        with SessionLocal() as db:
            if self._get(db, "enabled") == "1":
                self.start(persist=False)

    def start(self, persist: bool = True) -> None:
        if not self.supported:
            raise RuntimeError("Live collection reads Windows event logs and only runs on Windows")
        if persist:
            with SessionLocal() as db:
                self._set(db, "enabled", "1")
                db.commit()
        self.enabled = True
        if not self._thread or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._loop, name="custos-collector", daemon=True)
            self._thread.start()
        self._wake.set()

    def stop(self) -> None:
        with SessionLocal() as db:
            self._set(db, "enabled", "0")
            db.commit()
        self.enabled = False
        self._wake.set()
        for state in self.channels.values():
            state["status"] = "idle"

    def poll_once(self) -> int:
        total = 0
        for channel in windows.CHANNELS:
            state = self.channels[channel]
            with SessionLocal() as db:
                cursor = int(self._get(db, f"cursor:{channel}", "0") or 0)
                since = None if cursor else datetime.now(timezone.utc) - BACKFILL
                try:
                    pairs = windows.read_channel(channel, after_record=cursor, since=since)
                except windows.AccessDenied:
                    state.update(status="needs_admin", detail="Run CUSTOS as administrator to read this log")
                    continue
                except Exception as error:  # noqa: BLE001 - one bad channel must not stop the others
                    state.update(status="error", detail=f"{type(error).__name__}: {error}"[:200])
                    continue
                if pairs:
                    result = store_events(db, [e for _, e in pairs], "live-collector", channel)
                    self._set(db, f"cursor:{channel}", str(max(r for r, _ in pairs)))
                    db.commit()
                    state["collected"] += result["ingested"]
                    total += result["ingested"]
                state.update(status="collecting", detail="", last_read=datetime.now(timezone.utc).isoformat())
        return total

    def _loop(self) -> None:
        while True:
            if self.enabled:
                self.poll_once()
            self._wake.wait(INTERVAL)
            self._wake.clear()

    def status(self) -> dict:
        return {
            "supported": self.supported,
            "enabled": self.enabled,
            "admin": windows.is_admin(),
            "interval_seconds": INTERVAL,
            "channels": [{"name": name, **state} for name, state in self.channels.items()],
        }


collector = Collector()
