from app.agents.base import AgentResult, State
from app.detection.engine import is_external

NAME = "Response Agent"
TASK = "Recommend defensive containment and request analyst approval"


def run(state: State) -> AgentResult:
    flagged = [e for e in state.get("related", []) if e["flagged"]]
    refs = list(state.get("refs", []))[:6]
    kinds = {e["event_type"] for e in flagged}
    actions: list[dict] = []

    def add(action_type, target, title, justification, impact, risk, level):
        actions.append({"action_type": action_type, "target": target, "title": title, "justification": justification, "expected_impact": impact, "operational_risk": risk, "risk_level": level, "evidence_refs": refs})

    users = sorted({e["username"] for e in flagged if e["username"]})
    bad_ips = sorted({ip for e in flagged for ip in (e["src_ip"], e["dst_ip"]) if is_external(ip)})
    compromised_hosts = sorted({
        e["host"] for e in flagged
        if e["host"] and not e["host"].startswith("VPN") and (e["category"] == "privilege" or e["event_type"] == "file_download" or (e["process"] and "-EncodedCommand" in e["process"]) or e["bytes_out"] >= 200_000_000)
    })
    for ip in bad_ips[:3]:
        add("block_ip", ip, f"Block address {ip}", "External address appears in the flagged activity", "Stops further traffic with this address", "Could block a legitimate shared egress or remote user", "low")
    if "auth_success" in kinds or kinds & {"privilege_escalation", "group_member_added"}:
        for user in users[:2]:
            add("revoke_sessions", user, f"Revoke active sessions for {user}", "The account was used in a suspicious context", "Ends any session an intruder holds", "The user must sign in again", "low")
            add("reset_credentials", user, f"Force credential reset for {user}", "The account password may be known to another party", "Invalidates the current password", "User is locked out until the reset completes", "medium")
    if "group_member_added" in kinds:
        for user in users[:1]:
            add("remove_group_membership", user, f"Roll back new group membership of {user}", "Membership changed shortly after suspicious activity", "Removes the added privileges", "May break an approved change; check for a ticket first", "medium")
    for host in compromised_hosts[:2]:
        add("isolate_host", host, f"Isolate host {host}", "Privilege, execution or bulk-transfer activity on this host", "Limits lateral movement and data transfer", "Services on the host become unavailable", "high")
    if not actions:
        add("monitor", users[0] if users else state["anchor"]["host"] or "environment", "Keep under enhanced monitoring", "Evidence does not justify containment", "Surfaces further activity", "None", "low")
    return AgentResult(
        summary=f"{len(actions)} defensive actions proposed. Nothing is applied without analyst approval, and CUSTOS never changes systems by itself.",
        findings=[a["title"] for a in actions],
        confidence=state.get("risk", {}).get("score", 50) / 100,
        evidence_refs=refs,
        updates={"actions": actions},
        facts={"risk": state.get("risk", {}), "proposed_actions": [a["title"] for a in actions]},
    )
