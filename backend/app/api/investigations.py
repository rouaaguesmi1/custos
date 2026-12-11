from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.events import public
from app.database import get_db
from app.detection import generator
from app.detection.engine import run_detection
from app.investigations import service
from app.models import AgentExecution, AnalystFeedback, Evidence, Incident, Investigation, ResponseAction, SecurityEvent
from app.schemas import FeedbackIn, InvestigateIn
from app.utils.audit import record
from app.utils.bus import bus
from app.utils.common import serialize

router = APIRouter(prefix="/api", tags=["investigations"])


def brief(db: Session, item: Investigation) -> dict:
    incident = db.get(Incident, item.incident_id) if item.incident_id else None
    data = serialize(item)
    data.pop("report_markdown")
    data.pop("result")
    data["title"] = incident.title if incident else f"Review of EVT-{item.anchor_event_id:05d}"
    return data


@router.get("/incidents")
def incidents(db: Session = Depends(get_db)):
    rows = db.scalars(select(Incident).order_by(Incident.last_seen.desc()))
    counts = dict(db.execute(select(SecurityEvent.incident_id, func.count()).group_by(SecurityEvent.incident_id)).all())
    latest = dict(db.execute(select(Investigation.incident_id, func.max(Investigation.id)).group_by(Investigation.incident_id)).all())
    return [{**serialize(i), "event_count": counts.get(i.id, 0), "investigation_id": latest.get(i.id)} for i in rows]


def _start(db: Session, event_id: int | None, incident_id: int | None) -> dict:
    try:
        item = service.create(db, event_id, incident_id)
    except LookupError as error:
        raise HTTPException(404, str(error)) from error
    except service.Conflict as error:
        return {"investigation_id": int(str(error)), "existing": True}
    service.submit(item.id)
    return {"investigation_id": item.id, "existing": False}


@router.post("/investigations", status_code=202)
def create(payload: InvestigateIn, db: Session = Depends(get_db)):
    if not payload.event_id and not payload.incident_id:
        raise HTTPException(422, "Provide event_id or incident_id")
    return _start(db, payload.event_id, payload.incident_id)


@router.post("/demo/run", status_code=202)
def demo(db: Session = Depends(get_db)):
    run = db.scalar(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.event_type == "group_member_added", SecurityEvent.label_malicious)) - 1
    events = [SecurityEvent(**row) for row in generator.credential_attack(max(run, 0))]
    db.add_all(events)
    record(db, "analyst", "demo.started", "credential-attack", f"{len(events)} synthetic events injected")
    db.commit()
    run_detection(db)
    ids = {e.id for e in events}
    incident_id = next(e.incident_id for e in db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(ids), SecurityEvent.incident_id.is_not(None)).order_by(SecurityEvent.id.desc())))
    bus.publish("events", count=len(events), incidents=1)
    return _start(db, None, incident_id)


@router.get("/investigations")
def list_investigations(db: Session = Depends(get_db)):
    return [brief(db, i) for i in db.scalars(select(Investigation).order_by(Investigation.id.desc()).limit(100))]


def _get(db: Session, investigation_id: int) -> Investigation:
    item = db.get(Investigation, investigation_id)
    if not item:
        raise HTTPException(404, "Investigation not found")
    return item


@router.get("/investigations/{investigation_id}")
def detail(investigation_id: int, db: Session = Depends(get_db)):
    item = _get(db, investigation_id)

    def children(model):
        return [serialize(r) for r in db.scalars(select(model).where(model.investigation_id == item.id).order_by(model.id))]

    evidence = children(Evidence)
    ids = sorted({i for e in evidence for i in e["event_ids"]} | {item.anchor_event_id})
    events = [public(e) for e in db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(ids)).order_by(SecurityEvent.timestamp))]
    history = [serialize(r) for r in db.scalars(select(Investigation).where(Investigation.incident_id == item.incident_id, Investigation.id != item.id))] if item.incident_id else []
    return {
        **brief(db, item),
        "result": item.result,
        "report_markdown": item.report_markdown,
        "executions": children(AgentExecution),
        "evidence": evidence,
        "actions": children(ResponseAction),
        "feedback": children(AnalystFeedback),
        "events": events,
        "history": [{"id": h["id"], "status": h["status"], "started_at": h["started_at"]} for h in history],
    }


@router.get("/investigations/{investigation_id}/report", response_class=PlainTextResponse)
def report(investigation_id: int, download: bool = Query(False), db: Session = Depends(get_db)):
    item = _get(db, investigation_id)
    headers = {"Content-Disposition": f'attachment; filename="custos-INV-{item.id:04d}.md"'} if download else {}
    return PlainTextResponse(item.report_markdown, media_type="text/markdown", headers=headers)


@router.post("/investigations/{investigation_id}/feedback", status_code=201)
def feedback(investigation_id: int, payload: FeedbackIn, db: Session = Depends(get_db)):
    item = _get(db, investigation_id)
    row = AnalystFeedback(investigation_id=item.id, **payload.model_dump())
    db.add(row)
    record(db, payload.analyst, "feedback.recorded", f"INV-{item.id:04d}", payload.verdict)
    db.commit()
    return serialize(row)
