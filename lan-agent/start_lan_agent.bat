@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [SENTINELSCOPE] Creating Python virtual environment...
    python -m venv .venv
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
)

echo [SENTINELSCOPE] Starting Outbound Local LAN Scanning Agent...
echo Enter your Cloud Dashboard URL, Agent ID, and Token when prompted (or pass CLI args).
".venv\Scripts\python.exe" agent.py %*
pause
