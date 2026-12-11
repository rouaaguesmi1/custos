from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.detection import generator
from app.detection.engine import run_detection
from app.models import SecurityEvent
from app.schemas import GenerateIn, IngestIn
from app.utils.audit import record
from app.utils.bus import bus
from app.utils.common import serialize, utcnow

router = APIRouter(prefix="/api/events", tags=["events"])


def public(event: SecurityEvent) -> dict:
    data = serialize(event)
    data.pop("label_malicious")
    return data


def _store(db: Session, rows: list[dict], actor: str, label: str) -> dict:
    events = [SecurityEvent(**row) for row in rows]
    db.add_all(events)
    record(db, actor, "events.ingested", label, f"{len(events)} events")
    db.commit()
    incidents = run_detection(db)
    bus.publish("events", count=len(events), incidents=len(incidents))
    return {"ingested": len(events), "event_ids": [e.id for e in events], "new_incidents": [i.id for i in incidents]}


@router.get("")
def list_events(
    q: str = Query("", max_length=100),
    severity: str = "",
    source: str = "",
    category: str = "",
    hours: int = Query(0, ge=0, le=8760),
    flagged: bool | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    filters = []
    if q:
        text = q.strip()
        if text.upper().startswith("EVT-") and text[4:].isdigit():
            filters.append(SecurityEvent.id == int(text[4:]))
        else:
            columns = [SecurityEvent.message, SecurityEvent.username, SecurityEvent.host, SecurityEvent.src_ip, SecurityEvent.dst_ip, SecurityEvent.event_type, SecurityEvent.domain, SecurityEvent.process]
            filters.append(or_(*[c.icontains(text, autoescape=True) for c in columns]))
    for column, value in ((SecurityEvent.severity, severity), (SecurityEvent.source, source), (SecurityEvent.category, category)):
        if value:
            filters.append(column == value)
    if hours:
        filters.append(SecurityEvent.timestamp >= utcnow() - timedelta(hours=hours))
    if flagged is not None:
        filters.append(SecurityEvent.flagged == flagged)
    total = db.scalar(select(func.count()).select_from(SecurityEvent).where(*filters))
    rows = db.scalars(select(SecurityEvent).where(*filters).order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc()).limit(limit).offset(offset))
    return {"total": total, "items": [public(e) for e in rows]}


@router.get("/{event_id}")
def get_event(event_id: int, db: Session = Depends(get_db)):
    event = db.get(SecurityEvent, event_id)
    if not event:
        raise HTTPException(404, "Event not found")
    return public(event)


@router.post("", status_code=201)
def ingest(payload: IngestIn, db: Session = Depends(get_db)):
    rows = []
    for item in payload.events:
        data = item.model_dump()
        data["timestamp"] = data["timestamp"] or utcnow()
        rows.append(data)
    return _store(db, rows, "api", "ingestion")


@router.post("/generate", status_code=201)
def generate(payload: GenerateIn, db: Session = Depends(get_db)):
    run = db.scalar(select(func.count()).select_from(SecurityEvent)) % 97
    return _store(db, generator.scenario(payload.scenario, payload.count, run), "generator", payload.scenario)
