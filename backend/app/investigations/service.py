from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal
from app.investigations.report import build_report
from app.models import Evidence, Incident, Investigation, ResponseAction, SecurityEvent, ThreatIndicator
from app.orchestration.graph import workflow
from app.utils.audit import record
from app.utils.bus import bus
from app.utils.common import iso, serialize, utcnow

executor = ThreadPoolExecutor(max_workers=1)


class Conflict(RuntimeError):
    pass


def create(db: Session, event_id: int | None, incident_id: int | None, actor: str = "analyst") -> Investigation:
    incident = db.get(Incident, incident_id) if incident_id else None
    if incident_id and not incident:
        raise LookupError("Incident not found")
    event = db.get(SecurityEvent, event_id or (incident.anchor_event_id if incident else 0))
    if not event:
        raise LookupError("Event not found")
    incident = incident or (db.get(Incident, event.incident_id) if event.incident_id else None)
    scope = Investigation.incident_id == incident.id if incident else Investigation.anchor_event_id == event.id
    existing = db.scalar(select(Investigation).where(scope, Investigation.status.in_(["queued", "running", "awaiting_approval"])))
    if existing:
        raise Conflict(str(existing.id))
    settings = get_settings()
    investigation = Investigation(incident_id=incident.id if incident else None, anchor_event_id=event.id, llm_provider=settings.provider, llm_model=settings.model_name)
    db.add(investigation)
    if incident:
        incident.status = "investigating"
    db.flush()
    record(db, actor, "investigation.created", f"INV-{investigation.id:04d}", f"Anchor EVT-{event.id:05d}")
    db.commit()
    return investigation


def _event_dict(event: SecurityEvent) -> dict:
    data = serialize(event)
    data.pop("label_malicious")
    data["time"] = iso(event.timestamp)
    data["ts"] = event.timestamp.timestamp()
    return data


def run(investigation_id: int) -> None:
    try:
        _run(investigation_id)
    except Exception as error:
        with SessionLocal() as db:
            item = db.get(Investigation, investigation_id)
            item.status = "failed"
            item.summary = f"Investigation failed: {type(error).__name__}"
            item.completed_at = utcnow()
            incident = db.get(Incident, item.incident_id) if item.incident_id else None
            if incident:
                incident.status = "open"
            record(db, "orchestrator", "investigation.failed", f"INV-{investigation_id:04d}", str(error)[:300])
            db.commit()
        bus.publish("investigation", investigation_id=investigation_id, status="failed")


def _run(investigation_id: int) -> None:
    with SessionLocal() as db:
        item = db.get(Investigation, investigation_id)
        item.status = "running"
        db.commit()
        anchor = _event_dict(db.get(SecurityEvent, item.anchor_event_id))
        pool = [_event_dict(e) for e in db.scalars(select(SecurityEvent))]
        indicators = {i.value: serialize(i) for i in db.scalars(select(ThreatIndicator).where(ThreatIndicator.type != "technique"))}
    bus.publish("investigation", investigation_id=investigation_id, status="running")

    state = workflow.invoke({"investigation_id": investigation_id, "anchor": anchor, "pool": pool, "indicators": indicators, "errors": [], "llm_notes": {}, "evidence_count": 0, "refs": []})

    with SessionLocal() as db:
        item = db.get(Investigation, investigation_id)
        incident = db.get(Incident, item.incident_id) if item.incident_id else None
        risk = state.get("risk", {})
        actions = [ResponseAction(investigation_id=item.id, **a) for a in state.get("actions", [])]
        db.add_all(actions)
        failed = bool(state.get("errors"))
        item.risk_score = risk.get("score")
        item.verdict = risk.get("verdict", "Incomplete")
        entities = state.get("entities", {})
        notes = state.get("llm_notes", {})
        narrative = notes.get("Risk Assessment Agent", {}).get("summary")
        item.summary = narrative or (
            f"{item.verdict}. Activity involves {', '.join(entities.get('users', [])) or 'no named user'} on {', '.join(entities.get('hosts', [])) or 'no flagged host'}, "
            f"with {len(state.get('timeline', []))} timeline stages and {len(state.get('techniques', []))} candidate ATT&CK techniques."
        )
        item.result = {k: state.get(k) for k in ("detection", "hypotheses", "missing", "matches", "techniques", "timeline", "entities", "risk", "errors")}
        item.status = "awaiting_approval" if actions else ("failed" if failed else "completed")
        item.completed_at = utcnow()
        if incident:
            incident.risk_score = item.risk_score
            if risk:
                incident.severity = risk["severity"]
            incident.status = "awaiting_approval" if actions else ("open" if failed else "closed")
        db.flush()
        evidence = list(db.scalars(select(Evidence).where(Evidence.investigation_id == item.id).order_by(Evidence.id)))
        item.report_markdown = build_report(item, incident, state, evidence, actions)
        record(db, "orchestrator", "investigation.analysed", f"INV-{item.id:04d}", f"{item.status}; risk {item.risk_score}")
        db.commit()
        status = item.status
    bus.publish("investigation", investigation_id=investigation_id, status=status)


def submit(investigation_id: int) -> None:
    executor.submit(run, investigation_id)


def recover_interrupted(db: Session) -> None:
    for item in db.scalars(select(Investigation).where(Investigation.status.in_(["queued", "running"]))):
        item.status = "failed"
        item.summary = "Interrupted by a server restart"
        item.completed_at = utcnow()
        incident = db.get(Incident, item.incident_id) if item.incident_id else None
        if incident:
            incident.status = "open"
    db.commit()
