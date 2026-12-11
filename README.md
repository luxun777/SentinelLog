# SentinelLog — Security Log Analyzer

SentinelLog is a locally runnable, production-style Security Log Analyzer and SIEM built with **FastAPI**, **SQLAlchemy**, **SQLite**, **React**, **TypeScript**, **Tailwind CSS**, and **Recharts** for SOC Analyst workflows on Windows 11.

Every metric, chart, event, alert, and report originates strictly from ingested and persisted SQLite records—no hardcoded statistics, simulated ingestion, or fabricated threat intelligence.

## Features

- **Genuine Log Ingestion (Streaming / Chunked)**:
  - Linux authentication logs (`/var/log/auth.log`, `/var/log/secure`, SSH)
  - Web server access logs (Apache & Nginx Common/Combined formats)
  - Windows Security Event Logs exported as CSV or JSON (`4624`, `4625`, `4672`, `4688`, `4720`, `4728`, `4732`, `4740`, `7045`)
  - Multi-file upload, extension & size validation, SHA-256 duplicate event prevention, line-level parsing error tracking, and job reprocessing.
- **Rule-Based Detection Engine**:
  - `ssh_bruteforce`: SSH Brute-Force Detection (`>= 5` failed SSH attempts from one IP within `5` min)
  - `password_spraying`: Password Spraying Detection (`>= 10` failed attempts across `>= 5` distinct users within `10` min)
  - `repeated_failed_login`: Repeated Failed Login Detection
  - `success_after_failures`: Successful Login After Multiple Failures
  - `suspicious_web_requests`: SQLi indicators, path traversal, sensitive file probing, and excessive HTTP `401`/`403`/`404` responses
  - `windows_account_lockout`: Account Lockout Monitoring (Event ID `4740`)
  - `privileged_account_changes`: Account creation (`4720`), group membership changes (`4728`, `4732`), and service installation (`7045`)
  - Evidence-backed alerts with deduplication and analyst workflow (`New`, `Investigating`, `Resolved`, `False Positive`).
- **Analytics, IP Analysis & Investigation Workspace**:
  - Real SQLite-backed KPIs and 7 Recharts visualizations with clean empty states.
  - Event Explorer with full raw log inspection, normalized fields, and CSV/JSON export.
  - IP Analysis using Python `ipaddress` (private/public/loopback/reserved classification; optional external reputation showing `Not checked` when offline).
  - Investigation Workspace with IP/username correlation, evidence timelines, analyst notes, and audit logging.
- **Live Monitoring & Reporting**:
  - Approved-directory local file tailer handling log rotation and WebSocket updates (`/ws/events`).
  - CSV, JSON, and ReportLab PDF SOC reports for custom date ranges.

## Installation (Windows 11)

### 1. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
```

### 2. Frontend Setup
```powershell
cd frontend
npm.cmd install
```

*(Note: If PowerShell execution policy blocks `npm.ps1`, use `npm.cmd`.)*

## Running Locally

### Option A: One-Command Windows Startup Script
From the project root:
```powershell
.\scripts\start_sentinellog.ps1
```

### Option B: Manual Startup (Two Terminals)
Terminal 1 (Backend):
```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Terminal 2 (Frontend):
```powershell
cd frontend
npm.cmd run dev
```

Open `http://localhost:5173` in your browser (Swagger API docs: `http://127.0.0.1:8000/docs`).

## Demonstrating with Real System Logs (Windows 11)

1. Export real local Windows Security events into `sample_logs/windows_security_export.json` (run PowerShell as Administrator to read the Windows Security log):
   ```powershell
   .\scripts\export_windows_logs.ps1 -Format json -HoursBack 24 -MaxEvents 500
   ```
2. **Batch Analysis**: Open **Log Ingestion** in SentinelLog, select `sample_logs\windows_security_export.json`, and click **Upload & Process Logs**.
3. **Live Monitoring**: Open **Live Monitoring**, enter the full path to `sample_logs\windows_security_export.json`, and click **Start Monitoring File**. Any newly appended events or subsequent exports will stream into the UI via WebSockets.
4. **Linux / Web Logs**: Upload real `/var/log/auth.log`, `/var/log/secure`, Apache, or Nginx logs from any server in **Log Ingestion**.

## Automated Testing

Run backend tests (Pytest):
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```

Run frontend build & tests (TypeScript + Vitest):
```powershell
cd frontend
npm.cmd run build
npm.cmd test
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md)
- [docs/INSTALLATION.md](docs/INSTALLATION.md)
- [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
