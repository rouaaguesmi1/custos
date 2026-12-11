from app.agents.base import AgentResult, State
from app.utils.common import severity_for_score

NAME = "Risk Assessment Agent"
TASK = "Score likelihood and impact and state the uncertainty"


def run(state: State) -> AgentResult:
    flagged = [e for e in state.get("related", []) if e["flagged"]]
    kinds = {e["event_type"] for e in flagged}
    factors: list[dict] = []

    def add(dimension, label, points):
        factors.append({"dimension": dimension, "label": label, "points": points})

    add("likelihood", "Baseline", 10)
    if "auth_failure" in kinds:
        add("likelihood", "Repeated authentication failures", 15)
    if "auth_failure" in kinds and "auth_success" in kinds:
        add("likelihood", "Success following failures", 25)
    if state.get("matches"):
        add("likelihood", "Local indicator match", 15)
    if any(e["process"] and "-EncodedCommand" in e["process"] for e in flagged):
        add("likelihood", "Encoded command execution", 20)
    if kinds & {"privilege_escalation", "group_member_added"}:
        add("likelihood", "Privilege activity", 15)
    if len(state.get("techniques", [])) >= 3:
        add("likelihood", "Multiple attack stages", 10)

    add("impact", "Baseline", 20)
    hosts = {e["host"] for e in flagged if e["host"]}
    if any(h and ("SRV" in h or "DB" in h or h.startswith("DC")) for h in hosts):
        add("impact", "Server or domain controller involved", 25)
    if kinds & {"privilege_escalation", "group_member_added"}:
        add("impact", "Elevated privileges", 25)
    if any(e["bytes_out"] >= 200_000_000 for e in flagged):
        add("impact", "Possible data loss", 30)
    if "file_download" in kinds:
        add("impact", "Possible malicious code on endpoint", 20)

    likelihood = min(100, sum(f["points"] for f in factors if f["dimension"] == "likelihood"))
    impact = min(100, sum(f["points"] for f in factors if f["dimension"] == "impact"))
    score = min(95.0, round(0.6 * likelihood + 0.4 * impact, 1)) if flagged else 5.0
    if score >= 60:
        verdict = "Suspicious: likely compromise, not confirmed"
    elif score >= 35:
        verdict = "Suspicious: needs analyst review"
    else:
        verdict = "Low concern: no evidence of compromise"
    missing = state.get("missing", [])
    uncertainty = f"No host forensics or owner confirmation is available. {len(missing)} evidence gaps remain, and all intelligence and events in demo mode are synthetic."
    return AgentResult(
        summary=f"Risk {score}/100 ({severity_for_score(score)}). {verdict}.",
        findings=[f"Likelihood {likelihood}/100, impact {impact}/100", "Score = 0.6 × likelihood + 0.4 × impact, capped at 95 while compromise is unconfirmed", uncertainty],
        confidence=round(max(0.35, 0.85 - 0.07 * len(missing)), 2),
        evidence_refs=list(state.get("refs", [])),
        updates={"risk": {"score": score, "likelihood": likelihood, "impact": impact, "severity": severity_for_score(score), "verdict": verdict, "factors": factors, "uncertainty": uncertainty}},
        facts={"entities": state.get("entities", {}), "timeline": [s["label"] for s in state.get("timeline", [])], "score": score, "verdict": verdict, "factors": factors, "uncertainty": uncertainty},
    )
