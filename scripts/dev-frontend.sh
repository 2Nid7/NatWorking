#!/usr/bin/env bash
# Starts the Vite React development server on Linux/macOS.
set -euo pipefail
cd "$(dirname "$0")/../frontend"
npm run dev
