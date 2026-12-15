# VAI.AI — AI Vulnerability Scanner

An LLM-driven vulnerability assessment pipeline. A language model makes the
security decisions (recon planning, scan strategy, template selection,
template generation, finding triage) while a FastAPI backend orchestrates the
actual security toolchain and streams live results to a React dashboard.

![pipeline](docs/ARCHITECTURE.md)

## Architecture

```
Target → [AI Recon Planner] → subfinder ∥ amass → [httpx] →
[AI Scan Strategist] → [Nmap] → [AI Template Selector] → [Nuclei] →
[AI Template Generator] → [Nuclei (generated)] → [AI Finding Triage] →
[Report]
```

- **Recon Planner** picks recon tools/flags → subdomain list
- **httpx** finds live hosts + tech fingerprints
- **Scan Strategist** decides nmap intensity & priority surfaces
- **Template Selector** picks relevant Nuclei templates from the library
- **Template Generator** writes a brand-new Nuclei YAML when no template
  covers a detected tech/vuln, saved to `nuclei_templates/ai_generated/`
- **Finding Triage** dedupes, scores, and explains findings
- **Report** produces JSON + HTML artifacts

Every AI step has a **deterministic heuristic fallback**, so the full pipeline
runs even with no LLM API key (just less intelligent).

## Stack

| Layer | Choice |
|---|---|
| Backend | FastAPI (Python 3.11+) |
| Task runner | asyncio background tasks |
| DB | SQLite (dev) → PostgreSQL (prod, via docker-compose) |
| ORM | SQLAlchemy 2 (async) |
| Frontend | React + TypeScript + Tailwind + Vite |
| Live updates | WebSocket |
| AI | OpenAI-compatible endpoint (defaults to local `freellmapi`) |
| Tools | subfinder, amass, httpx, katana, nmap, nuclei |

## Prerequisites

- Python 3.11+, Node 18+
- The six security binaries on `PATH` (or set their paths in `.env`):
  `subfinder amass httpx katana nmap nuclei`
- A Nuclei template library: `nuclei -update-templates`
- (Optional) an LLM API key in `.env`; without one the pipeline uses
  heuristics.

## Quick start (local, no Docker)

```bash
# 1. Backend
cd backend  # or run from repo root
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then add your LLM_API_KEY
nuclei -update-templates
uvicorn backend.main:app --reload --port 8000

# 2. Frontend (separate shell)
cd frontend
npm install
npm run dev            # http://localhost:5173
```

The Vite dev server proxies `/api` and `/ws` to `http://localhost:8000`.

### Run a scan

```bash
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target":"example.com","profile":"quick"}'
# -> {"id":"<scan_id>", ...}

# Live stream:
#   ws://localhost:8000/ws/live/<scan_id>
# Results:
#   GET http://localhost:8000/api/results/<scan_id>
# Report:
#   GET http://localhost:8000/api/reports/<scan_id>/html
```

## CLI

A command-line scanner runs the same pipeline directly (no web stack) and
prints live stages, findings, and the report location:

```bash
python3 cli.py scan example.com --profile quick          # full run (LLM + heuristics fallback)
python3 cli.py scan 127.0.0.1:8080 --profile quick --offline   # skip LLM, pure heuristics
python3 cli.py scan 127.0.0.1:8080 --json                # emit full JSON at the end
python3 cli.py list                                      # recent scans
python3 cli.py show <scan_id>                            # stored scan state
python3 cli.py report <scan_id>                          # regenerate the report
```

## Verification

`verify/` contains an intentionally vulnerable local app plus an E2E check
(`python3 verify/verify.py`). See `verify/README.md`.

## Docker

```bash
cp .env.example .env   # add LLM_API_KEY
docker compose up --build
# Backend  : http://localhost:8000
# Frontend : http://localhost:5173
# Postgres : localhost:5432
```

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/scan` | Create + start a scan |
| GET | `/api/scan` | List scans |
| GET | `/api/scan/{id}` | Scan status/progress |
| POST | `/api/scan/{id}/stop` | Cancel a running scan |
| GET | `/api/results/{id}` | Findings + targets + reports |
| GET | `/api/results/{id}/findings` | Findings only |
| GET | `/api/reports/{id}` | List report files |
| POST | `/api/reports/{id}/generate` | Regenerate a report |
| GET | `/api/reports/{id}/{json\|html}` | Fetch a report |
| POST | `/api/ai/explain` | Explain a finding |
| POST | `/api/ai/generate-template` | Generate a Nuclei template |
| WS | `/ws/live/{id}` | Live pipeline events |

Interactive docs: `http://localhost:8000/docs`.

## Repository layout

See `docs/ARCHITECTURE.md` for the full spec. Top-level:

```
backend/         FastAPI app, AI layer, tool wrappers, pipeline
frontend/        React + TS + Tailwind dashboard
nuclei_templates/ ai_generated/ + custom/
reports/          JSON/HTML report output
docker-compose.yml
```

## Security notice

VAI.AI is an offensive-security tool. Only run scans against targets you own
or have explicit authorization to test. Unauthorized scanning is illegal.
