import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.intel.knowledge import map_techniques
from app.models import SecurityEvent, ThreatIndicator
from app.utils.common import SEVERITIES, serialize


def _layout(graph: nx.Graph) -> list[dict]:
    if not graph:
        return []
    positions = nx.spring_layout(graph, seed=11, k=2.2 / max(1, len(graph) ** 0.5), iterations=200)
    scale = 95 * max(3.5, len(graph) ** 0.58)
    return [
        {"id": node, **data, "degree": graph.degree[node], "x": round(float(positions[node][0]) * scale, 1), "y": round(float(positions[node][1]) * scale * 0.75, 1)}
        for node, data in graph.nodes(data=True)
    ]


def _pack(graph: nx.Graph) -> dict:
    return {"nodes": _layout(graph), "edges": [{"id": f"{a}->{b}", "source": a, "target": b, "relation": d.get("relation", "")} for a, b, d in graph.edges(data=True)]}


def attack_graph(db: Session, incident_id: int | None) -> dict:
    query = select(SecurityEvent).where(SecurityEvent.flagged)
    if incident_id:
        query = query.where(SecurityEvent.incident_id == incident_id)
    events = list(db.scalars(query.order_by(SecurityEvent.timestamp)))
    indicators = {i.value: i for i in db.scalars(select(ThreatIndicator).where(ThreatIndicator.type != "technique"))}
    graph = nx.Graph()

    def node(kind, value, severity="low", **details):
        key = f"{kind}:{value}"
        if key not in graph:
            graph.add_node(key, kind=kind, label=value, severity=severity, details=details, events=[])
        elif SEVERITIES.index(severity) > SEVERITIES.index(graph.nodes[key]["severity"]):
            graph.nodes[key]["severity"] = severity
        return key

    clusters: dict[tuple, list] = {}
    for event in events:
        clusters.setdefault((event.incident_id, event.event_type, event.username, event.src_ip, event.host), []).append(event)

    for (incident, kind, user, src, host), items in clusters.items():
        worst = max(items, key=lambda e: SEVERITIES.index(e.severity)).severity
        name = f"{kind.replace('_', ' ')}{f' ×{len(items)}' if len(items) > 1 else ''}"
        event_key = node("event", f"{name} · EVT-{items[0].id:05d}", worst, reasons=list(dict.fromkeys(max(items, key=lambda e: len(e.detection_reasons)).detection_reasons if len(items) == 1 else items[-1].detection_reasons)), first=serialize(items[0])["timestamp"], message=items[-1].message)
        linked = [event_key]

        def connect(kind_name, value, relation, **details):
            if not value:
                return
            key = node(kind_name, value, worst, **details)
            graph.add_edge(event_key, key, relation=relation)
            linked.append(key)
            if value in indicators:
                item = indicators[value]
                ioc = node("indicator", item.name, "high", indicator=item.value, source=item.source, description=item.description)
                graph.add_edge(key, ioc, relation="listed as")
                linked.append(ioc)

        connect("user", user, "account")
        connect("ip", src, "source")
        connect("host", host, "on host")
        for event in items:
            connect("ip", event.dst_ip, "destination")
            connect("process", event.process.split(" -")[0] if event.process else None, "executed", command=event.process)
            connect("domain", event.domain, "domain")
            connect("hash", event.file_hash[:12] if event.file_hash else None, "file", sha256=event.file_hash)
            if event.file_hash in indicators:
                item = indicators[event.file_hash]
                ioc = node("indicator", item.name, "high", indicator=item.value, source=item.source)
                graph.add_edge(event_key, ioc, relation="listed as")
        dicts = [{**serialize(e), "id": e.id} for e in items]
        for technique in map_techniques(dicts):
            key = node("technique", f"{technique['id']} {technique['name']}", "medium", tactic=technique["tactic"], url=technique["url"], status="hypothesis")
            graph.add_edge(event_key, key, relation="suggests")
            linked.append(key)
        for key in linked:
            graph.nodes[key]["events"] = sorted(set(graph.nodes[key]["events"]) | {e.id for e in items})
    return _pack(graph)


def intel_graph(db: Session) -> dict:
    items = list(db.scalars(select(ThreatIndicator)))
    by_value = {i.value: i for i in items}
    graph = nx.Graph()
    for item in items:
        kind = item.type
        label = f"{item.value} {item.name}" if kind == "technique" else item.value[:28]
        graph.add_node(item.value, kind=kind, label=label, severity="medium" if kind == "technique" else "high", details={"name": item.name, "source": item.source, "description": item.description}, events=[])
    for item in items:
        if item.type == "technique":
            continue
        for technique in item.techniques:
            if technique in by_value:
                graph.add_edge(item.value, technique, relation="maps to")
        for other in item.related:
            if other in by_value:
                graph.add_edge(item.value, other, relation="related")
    graph.remove_nodes_from(list(nx.isolates(graph)))
    return _pack(graph)
