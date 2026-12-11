import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AgentExecution, AnalystFeedback, Incident, Investigation, ResponseAction, SecurityEvent
from app.orchestration.graph import AGENTS
from app.utils.common import SEVERITIES, iso


def detection_quality(db: Session) -> dict:
    rows = db.execute(select(SecurityEvent.flagged, SecurityEvent.label_malicious).where(SecurityEvent.label_malicious.is_not(None))).all()
    tp = sum(1 for f, l in rows if f and l)
    fp = sum(1 for f, l in rows if f and not l)
    fn = sum(1 for f, l in rows if not f and l)
    tn = sum(1 for f, l in rows if not f and not l)
    ratio = lambda a, b: round(a / b, 4) if b else None
    return {"labelled_events": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn), "false_positive_rate": ratio(fp, fp + tn)}


def severity_trend(db: Session) -> list[dict]:
    rows = db.execute(select(SecurityEvent.timestamp, SecurityEvent.severity, SecurityEvent.flagged)).all()
    if not rows:
        return []
    data = pd.DataFrame(rows, columns=["timestamp", "severity", "flagged"])
    data["day"] = data["timestamp"].dt.strftime("%Y-%m-%d")
    output = []
    for day, group in data.groupby("day"):
        flagged = group[group["flagged"]]
        output.append({"day": day, "events": len(group), "detections": len(flagged), **{s: int((flagged["severity"] == s).sum()) for s in SEVERITIES}})
    return output[-8:]


def agent_stats(db: Session) -> list[dict]:
    runs = list(db.scalars(select(AgentExecution).order_by(AgentExecution.id.desc())))
    output = []
    for module in AGENTS:
        mine = [r for r in runs if r.agent == module.NAME]
        done = [r for r in mine if r.status == "completed"]
        durations = [r.duration_ms for r in done if r.duration_ms is not None]
        output.append({
            "name": module.NAME,
            "task": module.TASK,
            "status": "running" if any(r.status == "running" for r in mine[:6]) else ("degraded" if mine[:1] and mine[0].status == "failed" else "ready"),
            "completed": len(done),
            "failed": sum(1 for r in mine if r.status == "failed"),
            "llm_runs": sum(1 for r in done if r.reasoning_source == "llm"),
            "fallbacks": sum(1 for r in done if r.reasoning_source == "fallback"),
            "avg_duration_ms": round(sum(durations) / len(durations), 2) if durations else None,
            "recent": [{"investigation_id": r.investigation_id, "status": r.status, "summary": r.summary or r.error or "", "at": iso(r.started_at)} for r in mine[:6]],
        })
    return output


def analytics(db: Session) -> dict:
    investigations = list(db.scalars(select(Investigation)))
    times = [(i.completed_at - i.started_at).total_seconds() for i in investigations if i.completed_at and i.status != "failed"]
    actions = list(db.scalars(select(ResponseAction)))
    incidents = list(db.scalars(select(Incident)))
    feedback = list(db.scalars(select(AnalystFeedback)))
    return {
        "detection": detection_quality(db),
        "trend": severity_trend(db),
        "incidents_by_severity": {s: sum(1 for i in incidents if i.severity == s) for s in SEVERITIES},
        "investigations": {
            "total": len(investigations),
            "avg_seconds": round(sum(times) / len(times), 2) if times else None,
            "durations": [{"id": f"INV-{i.id:04d}", "seconds": round((i.completed_at - i.started_at).total_seconds(), 2)} for i in investigations if i.completed_at][-12:],
        },
        "agents": agent_stats(db),
        "responses": {s: sum(1 for a in actions if a.status == s) for s in ["pending", "executed", "rejected", "failed"]},
        "feedback": {v: sum(1 for f in feedback if f.verdict == v) for v in ["true_positive", "false_positive", "inconclusive"]},
    }
