from app.agents.base import AgentResult, State, evidence_item
from app.agents.detection import related_events

NAME = "Investigation Agent"
TASK = "Retrieve related events, form hypotheses and list missing evidence"


def run(state: State) -> AgentResult:
    related = related_events(state["anchor"], state["pool"])
    flagged = [e for e in related if e["flagged"]]
    kinds = {e["event_type"] for e in flagged}
    hosts = sorted({e["host"] for e in related if e["host"]})
    hypotheses, missing = [], []

    if "auth_failure" in kinds and "auth_success" in kinds:
        hypotheses.append("A password for the account may have been guessed and then used by an unauthorised party")
        missing += ["MFA challenge results for the successful sign-in", "Confirmation from the account owner about the sign-in"]
    if kinds & {"privilege_escalation", "group_member_added"}:
        hypotheses.append("The session may have been used to obtain or extend privileges")
        missing.append("Change ticket or approval record for the privilege change")
    if any(e["process"] and "-EncodedCommand" in e["process"] for e in flagged) or "file_download" in kinds:
        hypotheses.append("Unapproved code may have executed on an endpoint")
        missing += ["Process tree and command-line capture from the endpoint", "File sample or EDR verdict for the binary"]
    if any(e["bytes_out"] >= 200_000_000 for e in flagged):
        hypotheses.append("Data may have been transferred out of the network")
        missing.append("Proxy or DLP records describing the transferred content")
    if not hypotheses:
        hypotheses.append("The activity may be legitimate administrative or user behaviour")
        missing.append("Business justification from the system owner")

    evidence = [evidence_item(state, "context", "observed", f"{len(related)} events share the account or source within 60 minutes of the anchor, across hosts: {', '.join(hosts) or 'none'}", [e["id"] for e in related])]
    return AgentResult(
        summary=f"Collected {len(related)} related events ({len(flagged)} flagged). Leading hypothesis: {hypotheses[0]}.",
        findings=[f"Hypothesis: {h}" for h in hypotheses] + [f"Missing: {m}" for m in missing],
        confidence=round(min(0.85, 0.4 + 0.1 * len(kinds)), 2),
        evidence_refs=[e["ref"] for e in evidence],
        evidence=evidence,
        updates={"related": related, "hypotheses": hypotheses, "missing": missing},
        facts={"flagged_events": [{k: e[k] for k in ("time", "event_type", "username", "src_ip", "dst_ip", "host", "message")} for e in flagged][:30], "hypotheses": hypotheses, "missing_evidence": missing},
    )
