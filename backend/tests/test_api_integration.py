from __future__ import annotations

import asyncio
import json


def test_empty_database_analytics_and_lists(test_env):
    client = test_env["client"]

    ov = client.get("/api/analytics/overview")
    assert ov.status_code == 200
    data = ov.json()
    assert data["metrics"]["total_events"] == 0
    assert data["metrics"]["active_alerts"] == 0
    assert data["top_suspicious_ips"] == []

    hourly = client.get("/api/analytics/hourly")
    assert hourly.status_code == 200
    assert hourly.json() == []

    events = client.get("/api/events")
    assert events.status_code == 200
    assert events.json()["total"] == 0
    assert events.json()["items"] == []

    alerts = client.get("/api/alerts")
    assert alerts.status_code == 200
    assert alerts.json()["total"] == 0


def test_api_upload_validation(test_env):
    client = test_env["client"]

    # Reject disallowed extension
    res = client.post(
        "/api/ingestion/upload",
        files={"files": ("malware.exe", b"MZ...", "application/octet-stream")},
        data={"source_type": "auto"},
    )
    assert res.status_code == 400
    assert "Unsupported file extension" in res.json()["detail"]

    # Reject empty file
    res_empty = client.post(
        "/api/ingestion/upload",
        files={"files": ("empty.log", b"", "text/plain")},
        data={"source_type": "linux_auth"},
    )
    assert res_empty.status_code == 400


def test_end_to_end_upload_alerts_ip_and_reports(test_env):
    client = test_env["client"]

    log_content = "\n".join(
        [
            "2026-12-11T08:00:00Z auth01 sshd[101]: Failed password for admin from 93.184.216.34 port 50101 ssh2",
            "2026-12-11T08:00:30Z auth01 sshd[102]: Failed password for admin from 93.184.216.34 port 50102 ssh2",
            "2026-12-11T08:01:00Z auth01 sshd[103]: Failed password for admin from 93.184.216.34 port 50103 ssh2",
            "2026-12-11T08:01:30Z auth01 sshd[104]: Failed password for admin from 93.184.216.34 port 50104 ssh2",
            "2026-12-11T08:02:00Z auth01 sshd[105]: Failed password for admin from 93.184.216.34 port 50105 ssh2",
            "2026-12-11T08:03:00Z auth01 sshd[106]: Accepted password for jsmith from 10.0.0.25 port 50106 ssh2",
            "corrupted line without valid syslog header",
        ]
    ).encode("utf-8")

    up = client.post(
        "/api/ingestion/upload",
        files={"files": ("auth.log", log_content, "text/plain")},
        data={"source_type": "linux_auth"},
    )
    assert up.status_code == 201
    job = up.json()[0]
    assert job["parsed_events"] == 6
    assert job["failed_lines"] == 1
    assert job["status"] == "completed_with_errors"
    assert job["alerts_generated"] >= 1

    # Check parsing error recorded
    job_detail = client.get(f"/api/ingestion/jobs/{job['id']}")
    assert job_detail.status_code == 200
    assert len(job_detail.json()["parsing_errors"]) == 1

    # Check analytics
    ov = client.get("/api/analytics/overview").json()
    assert ov["metrics"]["total_events"] == 6
    assert ov["metrics"]["failed_logins"] == 5
    assert ov["metrics"]["successful_logins"] == 1
    assert ov["metrics"]["unique_source_ips"] == 2

    # IP classification (public vs private)
    pub_ip = client.get("/api/ip/93.184.216.34").json()
    assert pub_ip["ip_info"]["classification"] == "public"
    assert pub_ip["ip_info"]["is_private"] is False
    assert pub_ip["external_reputation"]["status"] == "Not checked"

    priv_ip = client.get("/api/ip/10.0.0.25").json()
    assert priv_ip["ip_info"]["classification"] == "private"
    assert priv_ip["ip_info"]["is_private"] is True

    bad_ip = client.get("/api/ip/not-an-ip")
    assert bad_ip.status_code == 400

    # Alert status change + analyst note + evidence preserved
    alerts = client.get("/api/alerts").json()["items"]
    assert len(alerts) >= 1
    alert_id = alerts[0]["id"]

    patch_res = client.patch(f"/api/alerts/{alert_id}", json={"status": "Investigating"})
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "Investigating"

    note_res = client.post(
        f"/api/alerts/{alert_id}/notes",
        json={"author": "Analyst A", "note": "Verified repeated SSH brute-force from 93.184.216.34."},
    )
    assert note_res.status_code == 201

    detail = client.get(f"/api/alerts/{alert_id}").json()
    assert len(detail["evidence_events"]) >= 5
    assert len(detail["notes"]) == 1

    # Exports: events CSV/JSON and reports CSV/JSON/PDF
    ev_csv = client.get("/api/events/export?format=csv")
    assert ev_csv.status_code == 200
    assert "93.184.216.34" in ev_csv.text

    ev_json = client.get("/api/events/export?format=json")
    assert ev_json.status_code == 200
    assert len(ev_json.json()) == 6

    rep_json = client.post("/api/reports/generate", json={"format": "json"})
    assert rep_json.status_code == 200
    assert rep_json.json()["summary"]["total_events"] == 6

    rep_csv = client.post("/api/reports/generate", json={"format": "csv"})
    assert rep_csv.status_code == 200
    assert "SentinelLog Security Analysis Report" in rep_csv.text

    rep_pdf = client.post("/api/reports/generate", json={"format": "pdf"})
    assert rep_pdf.status_code == 200
    assert rep_pdf.content[:4] == b"%PDF"


def test_live_monitoring_and_websocket(test_env):
    client = test_env["client"]
    monitored_file = test_env["monitor_dir"] / "live_auth.log"
    monitored_file.write_text(
        "2026-12-11T09:00:00Z srv1 sshd[10]: Failed password for root from 198.51.100.200 port 1111 ssh2\n",
        encoding="utf-8",
    )

    # Path outside allowlist must be rejected
    bad_mon = client.post(
        "/api/monitoring/start",
        json={"file_path": "C:/Windows/System32/drivers/etc/hosts", "source_type": "linux_auth"},
    )
    assert bad_mon.status_code == 400

    with client.websocket_connect("/ws/events") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"

        start_res = client.post(
            "/api/monitoring/start",
            json={"file_path": str(monitored_file), "source_type": "linux_auth"},
        )
        assert start_res.status_code == 200
        source_id = start_res.json()["id"]

        msg1 = ws.receive_json()
        assert msg1["type"] == "live_update"
        assert msg1["new_events_count"] == 1

        # Append a second line and trigger poll_once
        with monitored_file.open("a", encoding="utf-8") as fh:
            fh.write("2026-12-11T09:01:00Z srv1 sshd[11]: Accepted password for ops from 10.1.2.3 port 2222 ssh2\n")

        import app.monitoring.live_monitor as lm_mod
        asyncio.run(lm_mod.live_monitor.poll_once())
        msg2 = ws.receive_json()
        assert msg2["type"] == "live_update"
        assert msg2["new_events_count"] == 1

        stop_res = client.post("/api/monitoring/stop", json={"source_id": source_id})
        assert stop_res.status_code == 200
        assert stop_res.json()["is_monitored"] is False
