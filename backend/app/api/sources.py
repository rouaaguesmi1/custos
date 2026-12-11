import os
import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import Base, SessionLocal, engine, get_db
from app.detection import generator
from app.ingest import files, windows
from app.ingest.live import collector
from app.ingest.store import detection_lock, store_events
from app.intel.knowledge import seed_indicators
from app.models import SecurityEvent
from app.utils.audit import record
from app.utils.bus import bus

router = APIRouter(prefix="/api/sources", tags=["sources"])
MAX_UPLOAD = 200 * 1024 * 1024


@router.get("")
def status(db: Session = Depends(get_db)):
    total = db.scalar(select(func.count()).select_from(SecurityEvent))
    sample = db.scalar(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.simulated))
    return {"events": {"total": total, "sample": sample, "real": total - sample}, "live": collector.status()}


@router.post("/upload", status_code=201)
async def upload(request: Request, name: str = Query(min_length=1, max_length=255), db: Session = Depends(get_db)):
    body = await request.body()
    if not body:
        raise HTTPException(422, "The file is empty")
    if len(body) > MAX_UPLOAD:
        raise HTTPException(413, "Files over 200 MB are not supported; split the log first")
    safe = Path(name).name
    temp_path = None
    try:
        if safe.lower().endswith(".evtx"):
            handle, temp_path = tempfile.mkstemp(suffix=".evtx")
            with os.fdopen(handle, "wb") as out:
                out.write(body)
        try:
            parsed = files.parse(safe, body, temp_path)
        except windows.AccessDenied as error:
            raise HTTPException(403, str(error)) from error
        except (ValueError, UnicodeError) as error:
            raise HTTPException(422, f"Could not read {safe}: {error}") from error
    finally:
        if temp_path:
            os.unlink(temp_path)
    if not parsed.events:
        hint = "; ".join(parsed.errors) or "no security-relevant entries were recognised"
        raise HTTPException(422, f"Nothing imported from {safe} ({parsed.format}): {hint}")
    result = store_events(db, parsed.events, "analyst", f"file:{safe}")
    return {"file": safe, "format": parsed.format, "recognised": len(parsed.events), "ignored": parsed.skipped, "errors": parsed.errors, **result}


@router.post("/live/start")
def live_start():
    try:
        collector.start()
    except RuntimeError as error:
        raise HTTPException(409, str(error)) from error
    return collector.status()


@router.post("/live/stop")
def live_stop():
    collector.stop()
    return collector.status()


@router.post("/sample", status_code=201)
def load_sample(db: Session = Depends(get_db)):
    """Add the seven-day synthetic history (marked as sample data) for exploring the app."""
    if db.scalar(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.simulated)):
        raise HTTPException(409, "Sample data is already loaded")
    return store_events(db, generator.history(), "analyst", "sample-data")


@router.post("/reset")
def reset():
    """Erase every event, incident, investigation and action. The live collector starts again from the last 24 hours."""
    was_on = collector.enabled
    if was_on:
        collector.stop()
    with detection_lock:
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        with SessionLocal() as db:
            seed_indicators(db)
            record(db, "analyst", "workspace.reset", "all", "All events and investigations erased")
            db.commit()
    for state in collector.channels.values():
        state["collected"] = 0
    if was_on:
        collector.start()
    bus.publish("events", count=0, incidents=0)
    return {"reset": True}
