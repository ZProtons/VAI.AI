#!/usr/bin/env bash
# VAI.AI — run backend + frontend locally (no Docker).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# Ensure a .env exists.
if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env from .env.example — add your LLM_API_KEY."
fi

# Nuclei templates.
if ! nuclei -version >/dev/null 2>&1; then
  echo "nuclei not found on PATH." >&2
  exit 1
fi
nuclei -update-templates >/dev/null 2>&1 || true

# Backend.
echo "Starting backend on :8000 ..."
python3 -m uvicorn backend.main:app --reload --port 8000 &
BACKEND_PID=$!

# Frontend.
echo "Starting frontend on :5173 ..."
cd "$ROOT/frontend"
npm install >/dev/null
npm run dev -- --port 5173 &
FRONTEND_PID=$!

trap 'kill $BACKEND_PID $FRONTEND_PID 2>/dev/null || true' EXIT INT TERM

echo ""
echo "  Backend : http://localhost:8000/docs"
echo "  Frontend: http://localhost:5173"
echo "  Press Ctrl+C to stop both."
wait
