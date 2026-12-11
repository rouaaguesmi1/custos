from itertools import groupby

import networkx as nx

from app.agents.base import AgentResult, State, evidence_item

NAME = "Forensics Agent"
TASK = "Reconstruct the timeline and correlate entities"


def run(state: State) -> AgentResult:
    flagged = [e for e in state.get("related", []) if e["flagged"]]
    timeline = []
    for _, group in groupby(flagged, key=lambda e: (e["event_type"], e["username"], e["src_ip"], e["host"])):
        items = list(group)
        first = items[0]
        count = len(items)
        timeline.append({
            "start": first["time"],
            "end": items[-1]["time"],
            "event_type": first["event_type"],
            "label": first["message"] if count == 1 else f"{count} × {first['event_type'].replace('_', ' ')} on {first['host']}",
            "severity": items[-1]["severity"],
            "event_ids": [e["id"] for e in items],
        })

    graph = nx.Graph()
    for event in flagged:
        nodes = [(k, event[k]) for k in ("username", "src_ip", "host", "dst_ip", "domain") if event[k]]
        graph.add_nodes_from(nodes)
        for node in nodes[1:]:
            graph.add_edge(nodes[0], node)
    ranked = sorted(graph.degree, key=lambda pair: (-pair[1], str(pair[0])))
    entities = {
        "users": sorted({e["username"] for e in flagged if e["username"]}),
        "hosts": sorted({e["host"] for e in flagged if e["host"]}),
        "ips": sorted({ip for e in flagged for ip in (e["src_ip"], e["dst_ip"]) if ip}),
        "central": [f"{kind}: {value}" for (kind, value), _ in ranked[:3]],
    }
    evidence = [evidence_item(state, "timeline", "correlated", f"{step['label']} ({step['start']})", step["event_ids"]) for step in timeline]
    findings = [f"{len(timeline)} timeline stages across {len(entities['hosts'])} hosts and {len(entities['ips'])} addresses"]
    if entities["central"]:
        findings.append("Most connected entities: " + ", ".join(entities["central"]))
    return AgentResult(
        summary=f"Built a {len(timeline)}-stage timeline from {len(flagged)} flagged events.",
        findings=findings,
        confidence=0.9 if timeline else 0.3,
        evidence_refs=[e["ref"] for e in evidence],
        evidence=evidence,
        updates={"timeline": timeline, "entities": entities},
    )
