from app.agents.base import AgentResult, State, evidence_item
from app.detection.engine import is_external
from app.utils.common import SEVERITIES

NAME = "Detection Agent"
TASK = "Assess the anchor event and its neighbourhood for anomalies"


def related_events(anchor: dict, pool: list[dict]) -> list[dict]:
    window = 3600
    external = is_external(anchor["src_ip"])

    def linked(event):
        if abs((event["ts"] - anchor["ts"])) > window:
            return False
        if anchor["username"] and event["username"] == anchor["username"]:
            return True
        if external and event["src_ip"] == anchor["src_ip"]:
            return True
        if not anchor["username"]:
            return bool(anchor["host"]) and event["host"] == anchor["host"]
        return False

    return sorted([e for e in pool if linked(e)], key=lambda e: (e["ts"], e["id"]))


def run(state: State) -> AgentResult:
    anchor = state["anchor"]
    flagged = [e for e in related_events(anchor, state["pool"]) if e["flagged"]]
    suspicious = bool(flagged)
    severity = max((e["severity"] for e in flagged), key=SEVERITIES.index, default="low")
    reasons: dict[str, list[int]] = {}
    for event in flagged:
        for reason in event["detection_reasons"]:
            key = "Repeated authentication failures from one source" if "authentication failures for" in reason else reason
            reasons.setdefault(key, []).append(event["id"])
    evidence = [evidence_item(state, "detection", "observed", f"{reason} ({len(ids)} event{'s' if len(ids) > 1 else ''})", ids) for reason, ids in reasons.items()]
    peak = max((e["anomaly_score"] for e in flagged), default=0.0)
    findings = [item["description"] for item in evidence] or ["No detection rule fired for this event or its neighbours"]
    summary = (
        f"{len(flagged)} suspicious events linked to the anchor; initial severity {severity}."
        if suspicious
        else "No suspicious pattern found; activity is consistent with the baseline."
    )
    return AgentResult(
        summary=summary,
        findings=findings,
        confidence=round(min(0.95, 0.55 + 0.08 * len(reasons) + 0.1 * peak), 2),
        evidence_refs=[e["ref"] for e in evidence],
        evidence=evidence,
        updates={"detection": {"suspicious": suspicious, "severity": severity, "flagged_ids": [e["id"] for e in flagged], "peak_anomaly": peak}},
    )
