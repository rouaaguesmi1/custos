from dataclasses import dataclass, field
from typing import TypedDict


@dataclass
class AgentResult:
    summary: str
    findings: list[str] = field(default_factory=list)
    confidence: float = 0.5
    evidence_refs: list[str] = field(default_factory=list)
    updates: dict = field(default_factory=dict)
    evidence: list[dict] = field(default_factory=list)
    facts: dict = field(default_factory=dict)


class State(TypedDict, total=False):
    investigation_id: int
    anchor: dict
    pool: list[dict]
    indicators: dict
    detection: dict
    related: list[dict]
    hypotheses: list[str]
    missing: list[str]
    matches: list[dict]
    techniques: list[dict]
    timeline: list[dict]
    entities: dict
    risk: dict
    actions: list[dict]
    llm_notes: dict
    errors: list[str]
    evidence_count: int
    refs: list[str]


def evidence_item(state: State, kind: str, status: str, description: str, event_ids: list[int]) -> dict:
    number = state.get("evidence_count", 0) + 1
    state["evidence_count"] = number
    ref = f"E{number}"
    state["refs"] = [*state.get("refs", []), ref]
    return {"ref": ref, "kind": kind, "status": status, "description": description, "event_ids": event_ids}
