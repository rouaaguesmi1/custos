import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.events import public
from app.database import get_db
from app.evaluation import metrics
from app.intel.knowledge import technique_url
from app.investigations.graphview import attack_graph, intel_graph
from app.llm import client as llm
from app.models import AuditLog, Incident, Investigation, ResponseAction, SecurityEvent, ThreatIndicator
from app.response import executor
from app.schemas import DecisionIn
from app.utils.common import SEVERITIES, serialize

router = APIRouter(prefix="/api", tags=["operations"])
ACTIVE_INCIDENTS = ["open", "investigating", "awaiting_approval"]


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db)):
    count = lambda model, *where: db.scalar(select(func.count()).select_from(model).where(*where))
    incidents = list(db.scalars(select(Incident).order_by(Incident.last_seen.desc())))
    active = [i for i in incidents if i.status in ACTIVE_INCIDENTS]
    weights = {"low": 2, "medium": 5, "high": 10, "critical": 18}
    posture = max(0, 100 - sum(weights[i.severity] for i in active))
    focus = next((i for i in incidents if i.severity in {"critical", "high"} and i.status in ACTIVE_INCIDENTS), incidents[0] if incidents else None)
    timeline = []
    if focus:
        rows = list(db.scalars(select(SecurityEvent).where(SecurityEvent.incident_id == focus.id).order_by(SecurityEvent.timestamp)))
        seen = set()
        for row in rows:
            if row.event_type not in seen:
                seen.add(row.event_type)
                timeline.append(public(row))
    distribution = dict(db.execute(select(SecurityEvent.severity, func.count()).where(SecurityEvent.flagged).group_by(SecurityEvent.severity)).all())
    return {
        "total_events": count(SecurityEvent),
        "simulated_events": count(SecurityEvent, SecurityEvent.simulated),
        "detections": count(SecurityEvent, SecurityEvent.flagged),
        "incidents": {s: sum(1 for i in active if i.severity == s) for s in SEVERITIES},
        "active_incidents": len(active),
        "active_investigations": count(Investigation, Investigation.status.in_(["queued", "running", "awaiting_approval"])),
        "pending_actions": count(ResponseAction, ResponseAction.status == "pending"),
        "posture": {"score": posture, "label": "Strong" if posture >= 80 else "Guarded" if posture >= 55 else "Elevated risk" if posture >= 30 else "Critical attention", "formula": "100 minus weighted open incidents (low 2, medium 5, high 10, critical 18)"},
        "trend": metrics.severity_trend(db),
        "risk_distribution": [{"severity": s, "count": distribution.get(s, 0)} for s in SEVERITIES],
        "recent_events": [public(e) for e in db.scalars(select(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(7))],
        "focus": {"incident": serialize(focus), "timeline": timeline} if focus else None,
        "agents": [{k: a[k] for k in ("name", "status", "completed", "failed")} for a in metrics.agent_stats(db)],
        "activity": [serialize(a) for a in db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(8))],
    }


@router.get("/agents")
def agents(db: Session = Depends(get_db)):
    return {"llm": llm.health(), "agents": metrics.agent_stats(db)}


@router.get("/system")
def system():
    return llm.health()


@router.get("/intel")
def intel(q: str = Query("", max_length=100), type: str = "", db: Session = Depends(get_db)):
    filters = []
    if q:
        filters.append(or_(*[c.icontains(q, autoescape=True) for c in (ThreatIndicator.value, ThreatIndicator.name, ThreatIndicator.description, ThreatIndicator.source)]))
    if type:
        filters.append(ThreatIndicator.type == type)
    rows = db.scalars(select(ThreatIndicator).where(*filters).order_by(ThreatIndicator.type, ThreatIndicator.value))
    output = []
    for row in rows:
        column = [SecurityEvent.src_ip, SecurityEvent.dst_ip, SecurityEvent.domain, SecurityEvent.file_hash]
        sightings = db.scalar(select(func.count()).select_from(SecurityEvent).where(or_(*[c == row.value for c in column])))
        output.append({**serialize(row), "sightings": sightings, "technique_links": [{"id": t, "url": technique_url(t)} for t in row.techniques]})
    return output


@router.get("/intel/graph")
def intel_relationships(db: Session = Depends(get_db)):
    return intel_graph(db)


@router.get("/graph")
def graph(incident_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)):
    return attack_graph(db, incident_id)


@router.get("/responses")
def responses(status: str = "", db: Session = Depends(get_db)):
    query = select(ResponseAction).order_by(ResponseAction.id.desc())
    if status:
        query = query.where(ResponseAction.status == status)
    return [serialize(a) for a in db.scalars(query.limit(200))]


@router.post("/responses/{action_id}/decision")
def decision(action_id: int, payload: DecisionIn, db: Session = Depends(get_db)):
    try:
        return serialize(executor.decide(db, action_id, payload.decision, payload.analyst, payload.note))
    except LookupError as error:
        raise HTTPException(404, str(error)) from error
    except executor.AlreadyDecided as error:
        raise HTTPException(409, str(error)) from error


@router.get("/audit")
def audit(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    return [serialize(a) for a in db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))]


@router.get("/analytics")
def analytics(db: Session = Depends(get_db)):
    return metrics.analytics(db)


def _safe(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/analytics/export/{kind}")
def export(kind: str, db: Session = Depends(get_db)):
    if kind == "analytics.json":
        import json

        return Response(json.dumps(metrics.analytics(db), indent=2), media_type="application/json", headers={"Content-Disposition": 'attachment; filename="custos-analytics.json"'})
    models = {"incidents.csv": Incident, "audit.csv": AuditLog, "responses.csv": ResponseAction}
    if kind not in models:
        raise HTTPException(404, "Unknown export")
    model = models[kind]
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    names = [c.name for c in model.__table__.columns]
    writer.writerow(names)
    for row in db.scalars(select(model).order_by(model.id)):
        data = serialize(row)
        writer.writerow([_safe(data[n]) for n in names])
    return Response(buffer.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="custos-{kind}"'})
