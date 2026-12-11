from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path

FIXTURE_AUTH = Path(__file__).parent / "fixtures" / "real_linux_auth.log"


def test_soc_audit_utc_timestamps_and_success_after_failures_no_fp(test_env):
    client = test_env["client"]
    log_file = test_env["tmp_path"] / "saf_fp.log"
    # 3 failures -> 1 success (triggers alert with 4 events), then 1 clean success 1 min later (must NOT attach to alert)
    lines = [
        "2026-12-11T10:00:00Z host1 sshd[1]: Failed password for ops from 45.33.32.200 port 1001 ssh2",
        "2026-12-11T10:01:00Z host1 sshd[2]: Failed password for ops from 45.33.32.200 port 1002 ssh2",
        "2026-12-11T10:02:00Z host1 sshd[3]: Failed password for ops from 45.33.32.200 port 1003 ssh2",
        "2026-12-11T10:03:00Z host1 sshd[4]: Accepted password for ops from 45.33.32.200 port 1004 ssh2",
        "2026-12-11T10:04:00Z host1 sshd[5]: Accepted password for ops from 45.33.32.200 port 1005 ssh2",
    ]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with log_file.open("rb") as fh:
        res = client.post(
            "/api/ingestion/upload",
            files={"files": ("saf_fp.log", fh, "text/plain")},
            data={"source_type": "linux_auth"},
        )
    assert res.status_code == 201
    job = res.json()[0]
    assert job["parsed_events"] == 5

    # Verify UTC timezone-aware timestamps are returned (+00:00 or Z)
    events = client.get("/api/events").json()["items"]
    for ev in events:
        dt = datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00"))
        assert dt.tzinfo is not None

    alerts = client.get("/api/alerts").json()["items"]
    saf = [a for a in alerts if a["rule_name"] == "Successful Login After Multiple Failures"]
    assert len(saf) == 1
    assert saf[0]["event_count"] == 4
    assert len(saf[0]["evidence_event_ids"]) == 4


def test_soc_audit_ip_exact_matching_no_substring_collision(test_env):
    client = test_env["client"]
    log_file = test_env["tmp_path"] / "ip_collision.log"
    lines = [
        f"2026-12-11T11:00:0{i}Z gw sshd[10{i}]: Failed password for root from 10.0.0.10 port 300{i} ssh2"
        for i in range(5)
    ] + [
        "2026-12-11T11:01:00Z gw sshd[200]: Accepted password for admin from 10.0.0.1 port 4000 ssh2"
    ]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with log_file.open("rb") as fh:
        res = client.post(
            "/api/ingestion/upload",
            files={"files": ("ip_collision.log", fh, "text/plain")},
            data={"source_type": "linux_auth"},
        )
    assert res.status_code == 201

    # 10.0.0.1 must NOT inherit alerts belonging to 10.0.0.10
    ip1 = client.get("/api/ip/10.0.0.1").json()
    assert ip1["observed_behavior"]["total_events"] == 1
    assert ip1["associated_alerts"] == []

    ip10 = client.get("/api/ip/10.0.0.10").json()
    assert ip10["observed_behavior"]["total_events"] == 5
    assert len(ip10["associated_alerts"]) >= 1

    # Verify top-ips timestamps carry UTC offset
    top_ips = client.get("/api/analytics/top-ips").json()
    for row in top_ips:
        dt = datetime.fromisoformat(row["first_seen"].replace("Z", "+00:00"))
        assert dt.tzinfo is not None


def test_soc_audit_full_10_point_workflow(test_env):
    client = test_env["client"]

    # 1 & 2: Real log ingestion & accurate parsing
    with FIXTURE_AUTH.open("rb") as fh:
        up = client.post(
            "/api/ingestion/upload",
            files={"files": ("auth.log", fh, "text/plain")},
            data={"source_type": "linux_auth"},
        )
    assert up.status_code == 201
    job = up.json()[0]
    assert job["total_lines"] == 24
    assert job["parsed_events"] == 23
    assert job["failed_lines"] == 1

    # 4: Password spraying test (10 failures across 5 users from 198.51.100.99)
    spray_file = test_env["tmp_path"] / "spray_audit.log"
    users = ["u1", "u2", "u3", "u4", "u5"]
    spray_lines = [
        f"2026-12-11T12:00:{i:02d}Z gw sshd[50{i}]: Failed password for {users[i % 5]} from 198.51.100.99 port 610{i} ssh2"
        for i in range(10)
    ]
    spray_file.write_text("\n".join(spray_lines) + "\n", encoding="utf-8")
    with spray_file.open("rb") as fh:
        up2 = client.post(
            "/api/ingestion/upload",
            files={"files": ("spray_audit.log", fh, "text/plain")},
            data={"source_type": "linux_auth"},
        )
    assert up2.status_code == 201

    # 3, 4, 5: Brute-force, Password Spraying, and Evidence-backed alerts
    alerts = client.get("/api/alerts?page=1&page_size=50").json()["items"]
    assert any(a["rule_name"] == "SSH Brute-Force Detection" and a["source_ip"] == "45.33.32.156" for a in alerts)
    spray = [a for a in alerts if a["rule_name"] == "Password Spraying Detection"]
    assert len(spray) == 1
    assert spray[0]["source_ip"] == "198.51.100.99"
    for a in alerts:
        assert a["event_count"] > 0
        assert len(a["evidence_event_ids"]) == a["event_count"]

    # 6 & 7: IP analytics and Hourly activity
    ov = client.get("/api/analytics/overview").json()
    assert ov["metrics"]["total_events"] == 33
    hourly = client.get("/api/analytics/hourly").json()
    assert sum(h["total_events"] for h in hourly) == 33

    # 8: Live monitoring + log rotation
    mon_file = test_env["monitor_dir"] / "audit_live.log"
    mon_file.write_text(
        "2026-12-11T13:00:00Z gw sshd[900]: Failed password for root from 45.33.32.156 port 7001 ssh2\n",
        encoding="utf-8",
    )
    with client.websocket_connect("/ws/events") as ws:
        ws.receive_json()
        start_r = client.post("/api/monitoring/start", json={"file_path": str(mon_file), "source_type": "linux_auth"})
        assert start_r.status_code == 200
        src_id = start_r.json()["id"]
        msg = ws.receive_json()
        assert msg["new_events_count"] == 1

        # Simulate truncation/rotation
        mon_file.write_text(
            "2026-12-11T13:05:00Z gw sshd[901]: Accepted password for deploy from 10.0.0.5 port 7002 ssh2\n",
            encoding="utf-8",
        )
        import app.monitoring.live_monitor as lm_mod
        asyncio.run(lm_mod.live_monitor.poll_once())
        msg2 = ws.receive_json()
        assert msg2["new_events_count"] == 1
        client.post("/api/monitoring/stop", json={"source_id": src_id})

    # 9: Alert Investigation & evidence preservation
    target_alert_id = spray[0]["id"]
    assert client.patch(f"/api/alerts/{target_alert_id}", json={"status": "Resolved"}).status_code == 200
    assert client.post(f"/api/alerts/{target_alert_id}/notes", json={"author": "Senior SOC", "note": "Audit verified."}).status_code == 201
    detail = client.get(f"/api/alerts/{target_alert_id}").json()
    assert detail["status"] == "Resolved"
    assert len(detail["evidence_events"]) == 10
    assert len(detail["notes"]) == 1

    # 10: Report exports (JSON, CSV, PDF)
    r_json = client.post("/api/reports/generate", json={"format": "json"})
    assert r_json.status_code == 200
    assert r_json.json()["summary"]["total_events"] == 35
    r_csv = client.post("/api/reports/generate", json={"format": "csv"})
    assert r_csv.status_code == 200 and "Audit verified." in r_csv.text
    r_pdf = client.post("/api/reports/generate", json={"format": "pdf"})
    assert r_pdf.status_code == 200 and r_pdf.content[:4] == b"%PDF"


def test_rules_crud_null_validation_and_custom_evaluation(test_env):
    client = test_env["client"]

    rules = client.get("/api/rules").json()
    assert len(rules) == 7
    first_id = rules[0]["id"]

    # Null non-nullable fields must return 422 cleanly, not 500 IntegrityError
    bad_patch = client.patch(f"/api/rules/{first_id}", json={"threshold": None})
    assert bad_patch.status_code == 422

    # Valid update persists
    ok_patch = client.patch(
        f"/api/rules/{first_id}",
        json={"threshold": 7, "window_minutes": 10, "severity": "Critical"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["threshold"] == 7
    assert ok_patch.json()["severity"] == "Critical"

    # Create a custom rule and verify evaluation triggers an alert on matching ingested events
    log_file = test_env["tmp_path"] / "custom_rule_test.log"
    log_file.write_text(
        "2026-12-11T15:00:00Z host1 sudo: analyst : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id\n"
        "2026-12-11T15:00:30Z host1 sudo: analyst : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/whoami\n",
        encoding="utf-8",
    )
    with log_file.open("rb") as fh:
        up = client.post(
            "/api/ingestion/upload",
            files={"files": ("sudo.log", fh, "text/plain")},
            data={"source_type": "linux_auth"},
        )
    assert up.status_code == 201

    create_res = client.post(
        "/api/rules",
        json={
            "rule_key": "custom_sudo_burst",
            "name": "Custom Sudo Burst",
            "description": "Detects repeated sudo commands within 5 minutes.",
            "severity": "Medium",
            "enabled": True,
            "threshold": 2,
            "window_minutes": 5,
            "config_json": '{"event_category": "privilege", "event_outcome": "success", "keyword": "sudo"}',
        },
    )
    assert create_res.status_code == 201

    eval_res = client.post("/api/rules/evaluate")
    assert eval_res.status_code == 200
    assert eval_res.json()["alerts_triggered_or_updated"] >= 1

    alerts = client.get("/api/alerts").json()["items"]
    assert any(a["rule_name"] == "Custom Sudo Burst" and a["event_count"] == 2 for a in alerts)
