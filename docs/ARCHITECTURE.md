# Architecture

```
Next.js ──/api proxy──> FastAPI ──> SQLite
   └──── WebSocket ────────┘
FastAPI ──> detection engine ──> incidents
        └─> LangGraph ──> agents ──> evidence, actions, report
                                        └─> analyst decision ──> simulated executor ──> audit log
```

## Workflow

```
START → Detection ─┬─ suspicious → Investigation → Intelligence → Forensics → Risk ─┬─ score ≥ 35 → Response → END
                   └─ benign ─────────────────────────────────────────────────→ Risk ─┴─ score < 35 → END
```

- Each agent attempt is stored with status, duration, confidence, findings and evidence references.
- A failing agent is retried once; the workflow then continues and records the failure.
- The graph ends before authorization. The investigation is persisted as `awaiting_approval`, and decisions go through the response API.
- Investigations run one at a time on a background thread. Those interrupted by a restart are marked failed.

## Detection

Rules produce the flag and the explanation. An Isolation Forest provides an anomaly score that raises the score of events a rule already matched; it never flags an event by itself. The detector does not read the ground-truth labels.

## Risk score

`0.6 × likelihood + 0.4 × impact`, from the listed factors, capped at 95 because compromise is never confirmed automatically.

## Data model

SecurityEvent, Incident, Investigation, AgentExecution, ThreatIndicator, Evidence, ResponseAction, AuditLog, AnalystFeedback.

## API

| Method | Path |
|---|---|
| GET / POST | `/api/events`, `/api/events/{id}` |
| POST | `/api/events/generate` |
| GET | `/api/incidents` |
| GET / POST | `/api/investigations`, `/api/investigations/{id}` |
| GET / POST | `/api/investigations/{id}/report`, `/api/investigations/{id}/feedback` |
| POST | `/api/demo/run` |
| GET | `/api/agents`, `/api/system`, `/api/dashboard` |
| GET | `/api/intel`, `/api/intel/graph`, `/api/graph` |
| GET / POST | `/api/responses`, `/api/responses/{id}/decision` |
| GET | `/api/audit`, `/api/analytics`, `/api/analytics/export/{file}` |
| WS | `/ws` |

Ingestion example:

```bash
curl -X POST http://127.0.0.1:8000/api/events -H "Content-Type: application/json" \
  -d '{"events":[{"source":"auth","category":"authentication","event_type":"auth_failure","username":"demo","src_ip":"203.0.113.9"}]}'
```
