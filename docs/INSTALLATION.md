# SentinelLog Installation Guide (Windows 11)

## Prerequisites

- Python 3.11 or 3.12
- Node.js 20+ and npm
- PowerShell 5.1+ (built into Windows 11)

## Quick Start

1. Copy `.env.example` to `.env` if you want custom settings (optional; sensible defaults work out of the box).
2. Set up the backend:
   ```powershell
   cd backend
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   alembic upgrade head
   uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
   ```
3. Set up the frontend (in a second terminal):
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
4. Open `http://localhost:5173` in your browser.

## Using the Windows Startup Script

From the project root in PowerShell:
```powershell
.\scripts\start_sentinellog.ps1
```
