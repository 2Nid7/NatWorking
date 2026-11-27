#!/usr/bin/env bash
# Runs both backend (Pytest) and frontend (Vitest) automated test suites on Linux/macOS.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "Running backend tests..."
(cd "$ROOT_DIR/backend" && ./.venv/bin/pytest -v)

echo "Running frontend tests..."
(cd "$ROOT_DIR/frontend" && npm test)
