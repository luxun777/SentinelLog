# SentinelLog User Guide

1. **Log Ingestion**: Navigate to **Log Ingestion**, select the log source type (`auto`, `linux_auth`, `apache_access`, `nginx_access`, or `windows_security`), and upload one or more `.log`, `.txt`, `.csv`, or `.json` files. Review parsed counts, duplicates skipped, and any line-level parsing errors.
2. **Overview Dashboard**: Monitor database-backed KPIs and charts. Filter by timeframe (`24h`, `7d`, `30d`, or custom range), `source_ip`, `username`, or `event_type`. If no logs have been ingested yet, the dashboard renders clean empty states.
3. **Event Explorer**: Search normalized events by IP, username, category, outcome, or date range. Click any row to inspect the normalized schema, raw original log, and linked alerts, or export filtered rows to CSV/JSON.
4. **Detection Alerts & Investigations**: Filter alerts by severity, rule, status, IP, or username. Open any alert in the **Investigations** workspace to inspect evidence events, IP/user correlation, change status (`New`, `Investigating`, `Resolved`, `False Positive`), and record analyst notes.
5. **IP Analysis**: Analyze observed source IPs, private vs. public classification (via Python `ipaddress`), targeted usernames, and timeline. External reputation checks are optional and explicitly show `Not checked` unless an API key is configured and requested.
6. **Live Monitoring**: Add an approved local log path (for example a file exported via `scripts/export_windows_logs.ps1` or a sample log file) and start monitoring. Newly appended lines are tailed, parsed, persisted, evaluated by the detection engine, and pushed to the UI via WebSockets.
7. **Reports**: Generate CSV, JSON, or PDF SOC reports for any date range directly from persisted database records.
