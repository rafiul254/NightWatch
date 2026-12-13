# NightWatch

**Byte City · Ai Hackathon — Night Watch**  
A deterministic Python API for processing synthetic banking events, applying live spoken fraud rules, and returning ledger-aware decisions.

> All customers, accounts, events, and transactions in this project are synthetic. NightWatch does not connect to a real bank or payment rail.

## Overview

NightWatch implements the API contract for the Byte City Night Watch preliminary problem. It accepts one event at a time, restores per-night sequence order when deliveries arrive out of order, evaluates the active ruleset, applies balance and hold effects, and returns a synchronous JSON response.

The runtime uses only the Python standard library. Rule text is compiled deterministically; no external AI service or model is called at runtime. A small control-room page is available at `/` for local demonstration, but the grader uses the HTTP API.

## Features

- **Session isolation:** each `session_id` has its own rules, event history, balances, holds, and response cache.
- **Ordered event processing:** out-of-order events are buffered for the configured gap timeout. Expired gaps are skipped; a late event for a skipped sequence returns `STALE_SEQ`.
- **Deterministic rule compilation:** spoken rules are compiled to typed conditions and evaluated against event fields, built-in facts, and supported history features.
- **Multiple matching rules:** rules are evaluated by priority and rule ID. If several match, the strictest decision wins: `DECLINE > HOLD > APPROVE`. `reason_codes` contains reasons only from matched rules with that winning rule-engine decision, in evaluation order.
- **Ledger-safe outcomes:** approved debits, reserved holds, analyst verdicts, account freezes, incoming credits, and hold-capacity limits are applied to the session ledger.
- **Idempotent delivery:** a retry with the same `session_id`, `seq`, and payload returns the original response even when `received_at` differs. A change to another payload field returns `409 PAYLOAD_MISMATCH`.

## Requirements

- Python 3.10 or newer
- `pytest` for the development test suite

The API itself has no third-party runtime dependencies. `requirements.txt` is intentionally minimal.

## Run locally

From the project directory:

```bash
python -m venv .venv
```

Activate the environment, then start the server:

```bash
# macOS / Linux
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt
python server.py
```

The server binds to `0.0.0.0` and uses the `PORT` environment variable; it defaults to port `8000` locally. Check readiness at:

```text
http://localhost:8000/health
```

Expected response:

```json
{"status":"ok"}
```

The optional dashboard is at `http://localhost:8000/`. It uses the same API and can replay the supplied practice fixture.

## API

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Returns HTTP 200 and `{"status":"ok"}`. |
| `POST` | `/decide` | Accepts one event as a JSON object and returns its synchronous JSON decision or contract-defined error. |
| `GET` | `/` or `/demo` | Serves the optional local replay dashboard. |

Each night starts with a `SESSION_START` event at sequence 1. Later events use the same `session_id` and increasing `seq` values. The `tests/fixtures/night0.json` file contains the public practice scenario; it is useful for local verification, not a table of answers for hidden tests.

### Example health check

```bash
curl -i http://localhost:8000/health
```

For every `/decide` request, send `Content-Type: application/json`. The API returns contract-defined JSON errors for invalid or conflicting requests; it does not return HTML error pages.

## Verify the project

Install the test dependency and run the suite:

```bash
python -m pip install pytest
pytest -q
python -m py_compile compiler.py engine.py server.py
```

The tests cover ordered delivery, rule compilation and evaluation, decision precedence, winning-rule reason codes, duplicate handling, ledger effects, and the Night 0 practice replay.

## Deploy

### Render Blueprint

The repository includes `render.yaml`. In Render, create a **Blueprint** from this repository and deploy the `main` branch. The blueprint configures a Python web service with:

- Build command: `pip install -r requirements.txt`
- Start command: `python server.py`
- Health-check path: `/health`
- Compute plan: Free

After deployment, submit the service's public HTTPS **base URL** (without `/health`). Verify the deployed service at `https://<service-name>.onrender.com/health` and send a test `POST /decide` before the submission deadline.

### Other Python hosts

Use Python 3.10+, install with `pip install -r requirements.txt`, start with `python server.py`, and configure the host to route its assigned port through the `PORT` environment variable. `Dockerfile` and `Procfile` are also included.

### State and uptime notice

All simulated-night state is held in process memory. A process restart, redeploy, or host spin-down clears active sessions; this implementation is intended to run as one service instance and should not be horizontally scaled without adding shared durable state.

Render Free services can spin down after 15 minutes without inbound traffic and may take about a minute to wake. For a judging window that enforces an 8-second `/decide` limit, an external HTTP monitor can request `GET /health` every five minutes to reduce idle spin-down risk. This does not prevent unexpected restarts or preserve in-memory state. See [Render's Free service limitations](https://docs.render.com/free) and [UptimeRobot monitoring intervals](https://help.uptimerobot.com/en/articles/11360876-what-is-a-monitoring-interval-in-uptimerobot).

## credits

- **Development assistance:** Arena.ai Agent Mode.
- **Runtime stack:** Python standard library (`http.server`, `threading`, `json`, and related modules).

## Team

**Team Innovex**
Developed by Rafiul Islam
