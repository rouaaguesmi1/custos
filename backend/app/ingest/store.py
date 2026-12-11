import hashlib
import threading

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.engine import run_detection
from app.models import EventFingerprint, SecurityEvent
from app.utils.audit import record
from app.utils.bus import bus

# Detection rescans and groups all events; two concurrent runs could create duplicate incidents.
detection_lock = threading.Lock()
FIELDS = ("timestamp", "event_type", "username", "host", "src_ip", "dst_ip", "process", "message")


def fingerprint(event: dict) -> str:
    raw = "\x1f".join(str(event.get(f) or "") for f in FIELDS)
    return hashlib.sha256(raw.encode()).hexdigest()


def store_events(db: Session, events: list[dict], actor: str, label: str) -> dict:
    """Insert events not seen before, run detection once, and report what happened."""
    digests = {fingerprint(e): e for e in events}
    known: set[str] = set()
    keys = list(digests)
    for start in range(0, len(keys), 500):
        known.update(db.scalars(select(EventFingerprint.digest).where(EventFingerprint.digest.in_(keys[start:start + 500]))))
    fresh = [(d, e) for d, e in digests.items() if d not in known]
    duplicates = len(events) - len(fresh)
    if not fresh:
        return {"ingested": 0, "duplicates": duplicates, "event_ids": [], "new_incidents": []}
    with detection_lock:
        rows = [SecurityEvent(**e) for _, e in fresh]
        db.add_all(rows)
        db.add_all(EventFingerprint(digest=d) for d, _ in fresh)
        record(db, actor, "events.ingested", label, f"{len(rows)} events ({duplicates} duplicates skipped)")
        db.commit()
        incidents = run_detection(db)
    bus.publish("events", count=len(rows), incidents=len(incidents))
    return {"ingested": len(rows), "duplicates": duplicates, "event_ids": [e.id for e in rows], "new_incidents": [i.id for i in incidents]}
