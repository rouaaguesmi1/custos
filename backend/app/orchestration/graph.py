import time

from langgraph.graph import END, START, StateGraph

from app.agents import detection, forensics, investigation, response, risk, threat_intel
from app.agents.base import State
from app.config import get_settings
from app.database import SessionLocal
from app.llm import client as llm
from app.models import AgentExecution, Evidence
from app.utils.bus import bus

AGENTS = [detection, investigation, threat_intel, forensics, risk, response]
LLM_AGENTS = {investigation.NAME, threat_intel.NAME, risk.NAME, response.NAME}
MAX_ATTEMPTS = 2


def execute(module, state: State) -> dict:
    settings = get_settings()
    investigation_id = state["investigation_id"]
    errors = list(state.get("errors", []))
    for attempt in range(1, MAX_ATTEMPTS + 1):
        if settings.step_delay:
            time.sleep(settings.step_delay)
        with SessionLocal() as db:
            row = AgentExecution(investigation_id=investigation_id, agent=module.NAME, task=module.TASK, attempt=attempt)
            db.add(row)
            db.commit()
            row_id = row.id
        bus.publish("agent", investigation_id=investigation_id, agent=module.NAME, status="running")
        started = time.perf_counter()
        working: State = {**state}
        try:
            result = module.run(working)
        except Exception as error:
            with SessionLocal() as db:
                row = db.get(AgentExecution, row_id)
                row.status = "failed"
                row.error = f"{type(error).__name__}: {error}"[:500]
                row.duration_ms = (time.perf_counter() - started) * 1000
                db.commit()
            bus.publish("agent", investigation_id=investigation_id, agent=module.NAME, status="failed")
            if attempt == MAX_ATTEMPTS:
                errors.append(f"{module.NAME}: {type(error).__name__}")
                return {"errors": errors}
            continue

        summary, findings, source, llm_error = result.summary, list(result.findings), "rules", None
        notes = dict(state.get("llm_notes", {}))
        if settings.provider != "mock" and module.NAME in LLM_AGENTS:
            try:
                for llm_attempt in range(2):
                    try:
                        narrative = llm.narrate(module.NAME, module.TASK, result.facts, working.get("refs", []), temperature=0.1 if not llm_attempt else 0.4)
                        break
                    except llm.LLMError:
                        if llm_attempt:
                            raise
                summary = narrative["summary"]
                findings += [f"LLM hypothesis (unverified): {h}" for h in narrative["hypotheses"]]
                notes[module.NAME] = narrative
                source = "llm"
            except llm.LLMError as error:
                source, llm_error = "fallback", str(error)

        with SessionLocal() as db:
            row = db.get(AgentExecution, row_id)
            row.status = "completed"
            row.summary = summary
            row.findings = findings
            row.confidence = result.confidence
            row.evidence_refs = result.evidence_refs
            row.reasoning_source = source
            row.error = llm_error
            row.duration_ms = (time.perf_counter() - started) * 1000
            for item in result.evidence:
                db.add(Evidence(investigation_id=investigation_id, agent=module.NAME, **item))
            db.commit()
        bus.publish("agent", investigation_id=investigation_id, agent=module.NAME, status="completed")
        carried = {k: working[k] for k in ("evidence_count", "refs") if k in working}
        return {**result.updates, **carried, "llm_notes": notes}
    return {"errors": errors}


def _node(module):
    return lambda state: execute(module, state)


def _after_detection(state: State) -> str:
    if "detection" in state and not state["detection"]["suspicious"]:
        return "risk"
    return "investigate"


def _after_risk(state: State) -> str:
    if state.get("risk", {}).get("score", 100) < 35:
        return END
    return "respond"


def build_graph():
    graph = StateGraph(State)
    names = ["detect", "investigate", "intel", "forensics", "assess", "respond"]
    for name, module in zip(names, AGENTS):
        graph.add_node(name, _node(module))
    graph.add_edge(START, "detect")
    graph.add_conditional_edges("detect", _after_detection, {"risk": "assess", "investigate": "investigate"})
    graph.add_edge("investigate", "intel")
    graph.add_edge("intel", "forensics")
    graph.add_edge("forensics", "assess")
    graph.add_conditional_edges("assess", _after_risk, ["respond", END])
    graph.add_edge("respond", END)
    return graph.compile()


workflow = build_graph()
