# Runs both backend (Pytest) and frontend (Vitest) automated test suites.
$ErrorActionPreference = "Stop"

Write-Host "Running backend tests..." -ForegroundColor Cyan
Set-Location "$PSScriptRoot\..\backend"
& ".\.venv\Scripts\pytest.exe" -v

Write-Host "Running frontend tests..." -ForegroundColor Cyan
Set-Location "$PSScriptRoot\..\frontend"
npm test
