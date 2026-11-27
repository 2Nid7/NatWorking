#!/usr/bin/env bash
# Starts the FastAPI backend development server on Linux/macOS.
set -euo pipefail
cd "$(dirname "$0")/../backend"
./.venv/bin/uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
