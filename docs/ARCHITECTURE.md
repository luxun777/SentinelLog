# SentinelLog Architecture

## Overview

SentinelLog is a local-first Security Information and Event Management (SIEM) and Security Log Analyzer designed for SOC Analyst workflows on Windows 11.

```
+-----------------------+      REST API / WS       +-----------------------+
|   React + TypeScript  | <----------------------> |    FastAPI Backend    |
|  Vite + Tailwind CSS  |                          |  Pydantic + Uvicorn   |
+-----------------------+                          +-----------+-----------+
                                                               |
                     +-----------------------------------------+-----------------------------------------+
                     |                                         |                                         |
                     v                                         v                                         v
         +-----------------------+                 +-----------------------+                 +-----------------------+
         |  Log Ingestion Engine |                 |   Detection Engine    |                 |  Live File Watcher    |
         |  (Streaming / Chunked)|                 |  (Rule-Based + Dedup) |                 | (Offset + Rotation)   |
         +-----------+-----------+                 +-----------+-----------+                 +-----------+-----------+
                     |                                         |                                         |
                     +-----------------------------------------+-----------------------------------------+
                                                               |
                                                               v
                                                   +-----------------------+
                                                   |    SQLite Database    |
                                                   | SQLAlchemy + Alembic  |
                                                   +-----------+-----------+
                                                               |
                                                               v
                                                   +-----------------------+
                                                   | Analytics & Reporting |
                                                   |   CSV / JSON / PDF    |
                                                   +-----------------------+
```

## Backend Module Layout

- `backend/app/core/`: Environment settings (`config.py`), logging, path validation, and security helpers.
- `backend/app/database/`: SQLAlchemy engine, session lifecycle, and Alembic migration setup.
- `backend/app/models/`: Normalized `events`, `alerts`, `detection_rules`, `log_sources`, `ingestion_jobs`, `parsing_errors`, `investigation_notes`, and `audit_logs`.
- `backend/app/schemas/`: Strict Pydantic request/response contracts.
- `backend/app/parsers/`: Pluggable streaming parsers for Linux `auth.log`/`secure`/SSH, Apache/Nginx access logs, and Windows Security Event Log CSV/JSON.
- `backend/app/detection/`: Rule engine evaluating brute-force, password spraying, repeated failed logins, success-after-failures, suspicious web requests, Windows lockouts (4740), and privileged account changes.
- `backend/app/monitoring/`: Safe local file tailer with inode/file-index rotation tracking and WebSocket broadcast manager.
- `backend/app/reports/`: Database-backed CSV, JSON, and ReportLab PDF report generator.
- `backend/app/api/`: Modular FastAPI routers for ingestion, events, alerts, analytics, IP intelligence, rules, monitoring, reports, settings, and WebSockets.
