# Starts the FastAPI backend development server using the local Python virtual environment.
$ErrorActionPreference = "Stop"
Set-Location "$PSScriptRoot\..\backend"
& ".\.venv\Scripts\uvicorn.exe" app.main:app --reload --host 127.0.0.1 --port 8000
