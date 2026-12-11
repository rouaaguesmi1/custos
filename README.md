# CUSTOS : Autonomous Cybersecurity Intelligence

A local, human-supervised security monitoring app with a six-agent LangGraph investigation workflow. It analyses **your own logs**: live Windows event logs from this computer, or log files you drop in. Synthetic sample data is available for exploring and is always labelled "sample". CUSTOS never changes a system by itself: approving a response action gives you the exact steps to apply.

![CUSTOS demo](docs/screenshots/custos-demo.gif)

*A simulated credential attack, investigated end to end by the agents running on a local Ollama model (`qwen2.5-coder:1.5b`).* Narrated walkthrough (1 min 30 s): [docs/demo/custos-demo.mp4](docs/demo/custos-demo.mp4).

| Investigation | Data Sources |
|---|---|
| ![AI investigation](docs/screenshots/investigation.png) | ![Data Sources](docs/screenshots/sources.png) |
| **Command Center** | **Response Center** |
| ![Command Center](docs/screenshots/dashboard.png) | ![Response Center](docs/screenshots/response.png) |

## Desktop app (Windows)

Build once:

```powershell
.\build_desktop.ps1
```

Then run `dist\CUSTOS\CUSTOS.exe` (copy the whole `dist\CUSTOS` folder anywhere). Data and settings are stored in `%LOCALAPPDATA%\CUSTOS`. On first launch it uses the first model already installed in Ollama, if Ollama is running. To include sign-in events (Windows Security log), right-click the app and choose **Run as administrator**.

## Getting data in

Open **Data Sources**:

- **Live monitoring of this computer** reads Windows event logs every 15 seconds: sign-ins and failed sign-ins, new accounts, admin group changes (Security log, needs administrator), new services and cleared logs (System), suspicious PowerShell, and Microsoft Defender detections. The first read covers the last 24 hours.
- **Import log files** by drag and drop: Windows `.evtx` exports, Linux `auth.log` / `secure`, CSV with a header row, JSON or JSON Lines. Column names are matched loosely (`user`, `Source IP`, `timestamp`, …). Re-importing the same file skips duplicates.
- **Sample data** and **Simulate an attack** add synthetic, clearly labelled events for testing.

## Requirements
- Python 3.12 or newer
- Node.js 20.9 or newer
- Optional: [Ollama](https://ollama.com) for local LLM narratives

## Run it

Terminal 1, backend (http://127.0.0.1:8000, API docs at `/docs`):

```bash
cd custos/backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

Windows PowerShell: use `py -m venv .venv` then `.venv\Scripts\Activate.ps1`.

Terminal 2, frontend (http://localhost:3000):

```bash
cd custos/frontend
npm install
npm run dev
```

SQLite starts empty. Open **Data Sources** to start live monitoring, import logs, or load sample data. Set `CUSTOS_SEED_ON_START=true` to load sample data automatically.

Without any configuration CUSTOS runs in **deterministic mock mode**: no API key, no model.

## Use a local model with Ollama

```bash
ollama pull llama3.2
```

Then, in `custos/`:

```bash
cp .env.example .env
```

Set in `.env`:

```
CUSTOS_LLM_PROVIDER=ollama
CUSTOS_OLLAMA_MODEL=llama3.2
```

Restart the backend. The top bar shows `ollama: llama3.2`; it says `(offline)` if Ollama is not running or the model is not pulled. Larger models (for example `qwen2.5:7b`) usually write better and run slower. On a CPU, raise `CUSTOS_LLM_TIMEOUT` if agents report fallbacks.

For a hosted OpenAI-compatible API, set `CUSTOS_LLM_PROVIDER=openai`, `CUSTOS_OPENAI_API_KEY`, and optionally the base URL and model. This sends investigation facts to that provider.

## What the model does and does not do

| Decided by rules and analytics | Written by the LLM |
|---|---|
| Detection, severity, related events, timeline, ATT&CK mapping, risk score, response actions, evidence | Short summaries and extra hypotheses for the Investigation, Threat Intelligence, Risk and Response agents |

LLM text is labelled; extra hypotheses are marked unverified. Output naming an IP address or ATT&CK ID absent from the supplied facts is rejected, as is malformed JSON. After one retry the agent keeps its deterministic text and is marked as a fallback. This check does **not** catch every possible invention (names, hosts, wording), so read LLM prose against the evidence list.

## Tests

```bash
cd backend && pytest
cd frontend && npm run typecheck && npm run build
```

## Reset

Use **Erase all data** on the Data Sources page, or stop the backend and delete `data/custos.db*`.

## Layout

```
backend/app/
  api/             REST routes
  agents/          six agents
  orchestration/   LangGraph workflow, retries, execution tracking
  detection/       rules, Isolation Forest, synthetic generator
  intel/           knowledge base and ATT&CK mapping
  investigations/  lifecycle, report, attack graph
  ingest/          log file parsers, Windows event log reader, live collector
  response/        approval and runbooks (never changes systems itself)
  evaluation/      metrics
  llm/             Ollama / OpenAI-compatible client
  utils/           audit, live updates
frontend/          Next.js app
data/              SQLite database
docs/              architecture, limitations, sample reports
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
