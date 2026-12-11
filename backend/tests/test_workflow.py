import time

from app.config import get_settings
from app.database import SessionLocal
from app.evaluation.metrics import detection_quality
from app.llm import client as llm


def wait(client, investigation_id):
    for _ in range(200):
        data = client.get(f"/api/investigations/{investigation_id}").json()
        if data["status"] not in {"queued", "running"}:
            return data
        time.sleep(0.05)
    raise AssertionError("investigation did not finish")


def run_demo(client):
    return wait(client, client.post("/api/demo/run").json()["investigation_id"])


def test_detection_finds_attacks_and_ignores_most_benign_noise(client):
    with SessionLocal() as db:
        quality = detection_quality(db)
    assert quality["recall"] >= 0.7
    assert quality["precision"] >= 0.7
    assert quality["false_positive_rate"] < 0.02
    assert client.get("/api/incidents").json()


def test_demo_runs_all_agents_with_evidence(client):
    data = run_demo(client)
    assert data["status"] == "awaiting_approval"
    assert [e["agent"] for e in data["executions"]] == ["Detection Agent", "Investigation Agent", "Threat Intelligence Agent", "Forensics Agent", "Risk Assessment Agent", "Response Agent"]
    assert data["risk_score"] >= 80
    assert {"T1110.001", "T1078", "T1098"} <= {t["id"] for t in data["result"]["techniques"]}
    assert data["result"]["timeline"] and data["evidence"] and data["actions"]
    assert "not confirmed" in data["verdict"]
    assert all(a["status"] == "pending" and not a["outcome"] for a in data["actions"])
    assert "# CUSTOS Incident Report" in data["report_markdown"]


def test_approval_simulates_and_audits(client):
    data = run_demo(client)
    first, *rest = data["actions"]
    done = client.post(f"/api/responses/{first['id']}/decision", json={"decision": "approve", "analyst": "tester"}).json()
    assert done["status"] == "executed" and done["outcome"].startswith("Approved")
    assert client.post(f"/api/responses/{first['id']}/decision", json={"decision": "reject", "analyst": "tester"}).status_code == 409
    for action in rest:
        assert client.post(f"/api/responses/{action['id']}/decision", json={"decision": "reject", "analyst": "tester"}).json()["status"] == "rejected"
    final = client.get(f"/api/investigations/{data['id']}").json()
    assert final["status"] == "completed"
    actions = {a["action"] for a in client.get("/api/audit").json()}
    assert {"response.approved", "response.runbook", "response.rejected", "investigation.closed"} <= actions


def test_repeated_demos_stay_separate(client):
    first, second = run_demo(client), run_demo(client)
    assert first["incident_id"] != second["incident_id"]


def test_benign_event_takes_short_path(client):
    benign = client.post("/api/events", json={"events": [{"source": "auth", "category": "authentication", "event_type": "auth_success", "username": "new.hire", "host": "WS-900", "src_ip": "10.20.90.9"}]}).json()
    data = wait(client, client.post("/api/investigations", json={"event_id": benign["event_ids"][0]}).json()["investigation_id"])
    agents = [e["agent"] for e in data["executions"]]
    assert not data["result"]["detection"]["suspicious"]
    assert agents == ["Detection Agent", "Risk Assessment Agent"]
    assert data["actions"] == [] and data["status"] == "completed"


def test_agent_failure_is_retried_and_recorded(client, monkeypatch):
    from app.agents import forensics

    monkeypatch.setattr(forensics, "run", lambda state: (_ for _ in ()).throw(ValueError("boom")))
    data = run_demo(client)
    failed = [e for e in data["executions"] if e["agent"] == "Forensics Agent"]
    assert [e["status"] for e in failed] == ["failed", "failed"]
    assert data["result"]["errors"]
    assert data["actions"]


def test_input_validation(client):
    assert client.post("/api/events", json={"events": [{"source": "auth", "category": "authentication", "event_type": "auth_failure", "src_ip": "nope"}]}).status_code == 422
    assert client.post("/api/investigations", json={}).status_code == 422
    assert client.post("/api/responses/1/decision", json={"decision": "approve", "analyst": " "}).status_code == 422


def test_llm_output_must_be_grounded(client, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_provider", "ollama")

    class Reply:
        def __init__(self, content):
            self.content = content

        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": self.content}}], "message": {"content": self.content}}

    monkeypatch.setattr(llm.httpx, "post", lambda *a, **k: Reply('{"summary": "Traffic from 8.8.8.8", "hypotheses": [], "evidence_refs": []}'))
    data = run_demo(client)
    assert {e["reasoning_source"] for e in data["executions"]} == {"rules", "fallback"}

    monkeypatch.setattr(llm.httpx, "post", lambda *a, **k: Reply('{"summary": "Evidence supports review.", "hypotheses": ["Possible misuse"], "evidence_refs": ["E1", "E999"]}'))
    data = run_demo(client)
    assert sum(e["reasoning_source"] == "llm" for e in data["executions"]) == 4
