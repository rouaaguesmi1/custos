from app.agents.base import AgentResult, State, evidence_item
from app.intel.knowledge import map_techniques

NAME = "Threat Intelligence Agent"
TASK = "Match indicators against local knowledge and map ATT&CK techniques"


def run(state: State) -> AgentResult:
    related = state.get("related", [])
    hits: dict[str, list[int]] = {}
    for event in related:
        for key in ("src_ip", "dst_ip", "domain", "file_hash"):
            value = event[key]
            if value in state["indicators"]:
                hits.setdefault(value, []).append(event["id"])
    matches = [{**state["indicators"][value], "event_ids": ids} for value, ids in hits.items()]
    evidence = [
        evidence_item(state, "intelligence", "local-match", f"{m['value']} is listed as '{m['name']}' in {m['source']}", m["event_ids"])
        for m in matches
    ]
    techniques = map_techniques(related)
    findings = [f"Indicator match: {m['value']} ({m['name']}; demo intelligence)" for m in matches]
    findings += [f"Possible {t['id']} {t['name']}: {t['basis']}" for t in techniques]
    if not matches:
        findings.insert(0, "No indicator in the local knowledge base matched; this does not establish that the activity is safe")
    return AgentResult(
        summary=f"{len(matches)} local indicator matches and {len(techniques)} candidate ATT&CK techniques. Technique mappings are analytical hypotheses.",
        findings=findings,
        confidence=round(min(0.9, 0.35 + 0.15 * len(matches) + 0.05 * len(techniques)), 2),
        evidence_refs=[e["ref"] for e in evidence],
        evidence=evidence,
        updates={"matches": matches, "techniques": techniques},
        facts={"indicator_matches": [{"value": m["value"], "name": m["name"], "source": m["source"]} for m in matches], "technique_candidates": [{"id": t["id"], "name": t["name"], "basis": t["basis"]} for t in techniques]},
    )
