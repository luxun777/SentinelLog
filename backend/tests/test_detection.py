from __future__ import annotations

from pathlib import Path
from app.detection.engine import DetectionEngine, seed_default_rules
from app.models.models import Alert, Event
from app.services.ingestion_service import ingest_file


def test_ssh_bruteforce_and_deduplication(test_env):
    db = test_env["SessionLocal"]()
    try:
        seed_default_rules(db)
        log_file = test_env["tmp_path"] / "ssh_bf.log"
        lines = [
            f"2026-12-11T10:0{i}:00Z web-01 sshd[100{i}]: Failed password for root from 203.0.113.99 port 5000{i} ssh2"
            for i in range(6)
        ]
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        job = ingest_file(db, log_file, "ssh_bf.log", source_type="linux_auth")
        assert job.parsed_events == 6
        assert job.alerts_generated >= 1

        alerts = db.query(Alert).filter(Alert.rule_name == "SSH Brute-Force Detection").all()
        assert len(alerts) == 1
        assert alerts[0].source_ip == "203.0.113.99"
        assert alerts[0].event_count == 6
        assert len(alerts[0].evidence_links) == 6

        # Re-ingesting the same file should skip duplicates and not duplicate alerts
        job2 = ingest_file(db, log_file, "ssh_bf.log", source_type="linux_auth")
        assert job2.parsed_events == 0
        assert job2.duplicate_events == 6
        alerts_after = db.query(Alert).filter(Alert.rule_name == "SSH Brute-Force Detection").all()
        assert len(alerts_after) == 1
    finally:
        db.close()


def test_password_spraying_detection(test_env):
    db = test_env["SessionLocal"]()
    try:
        log_file = test_env["tmp_path"] / "spray.log"
        users = ["alice", "bob", "charlie", "david", "eve", "frank"]
        lines = []
        for idx in range(12):
            user = users[idx % len(users)]
            lines.append(
                f"2026-12-11T11:0{idx // 2}:{(idx % 2) * 15:02d}Z gw sshd[20{idx}]: "
                f"Failed password for {user} from 198.51.100.77 port 4100{idx} ssh2"
            )
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        ingest_file(db, log_file, "spray.log", source_type="linux_auth")
        spray_alerts = db.query(Alert).filter(Alert.rule_name == "Password Spraying Detection").all()
        assert len(spray_alerts) == 1
        assert spray_alerts[0].severity == "Critical"
        assert spray_alerts[0].source_ip == "198.51.100.77"
        assert len(spray_alerts[0].evidence_links) == 12
    finally:
        db.close()


def test_success_after_failures_detection(test_env):
    db = test_env["SessionLocal"]()
    try:
        log_file = test_env["tmp_path"] / "compromise.log"
        lines = [
            "2026-12-11T12:00:00Z app-01 sshd[3001]: Failed password for deploy from 192.0.2.88 port 51001 ssh2",
            "2026-12-11T12:01:00Z app-01 sshd[3002]: Failed password for deploy from 192.0.2.88 port 51002 ssh2",
            "2026-12-11T12:02:00Z app-01 sshd[3003]: Failed password for deploy from 192.0.2.88 port 51003 ssh2",
            "2026-12-11T12:03:00Z app-01 sshd[3004]: Accepted password for deploy from 192.0.2.88 port 51004 ssh2",
        ]
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        ingest_file(db, log_file, "compromise.log", source_type="linux_auth")
        alerts = db.query(Alert).filter(Alert.rule_name == "Successful Login After Multiple Failures").all()
        assert len(alerts) == 1
        assert alerts[0].source_ip == "192.0.2.88"
        assert alerts[0].affected_username == "deploy"
        assert alerts[0].event_count == 4
    finally:
        db.close()


def test_suspicious_web_and_windows_rules(test_env):
    db = test_env["SessionLocal"]()
    try:
        web_log = test_env["tmp_path"] / "apache.log"
        web_lines = [
            '203.0.113.55 - - [11/Dec/2026:13:00:00 +0000] "GET /login?user=admin\'%20OR%201=1-- HTTP/1.1" 403 250 "-" "sqlmap"',
            '203.0.113.55 - - [11/Dec/2026:13:00:05 +0000] "GET /../../etc/passwd HTTP/1.1" 404 120 "-" "curl"',
            '203.0.113.55 - - [11/Dec/2026:13:00:10 +0000] "GET /.env HTTP/1.1" 404 120 "-" "curl"',
        ]
        web_log.write_text("\n".join(web_lines) + "\n", encoding="utf-8")
        ingest_file(db, web_log, "apache.log", source_type="apache_access")

        web_alerts = db.query(Alert).filter(Alert.rule_name == "Suspicious Web Requests").all()
        assert len(web_alerts) == 1
        assert "SQL injection indicator" in web_alerts[0].description

        win_log = test_env["tmp_path"] / "windows_sec.json"
        win_log.write_text(
            '[{"TimeCreated":"2026-12-11T14:00:00Z","EventID":4740,"Computer":"DC01","TargetUserName":"jdoe"},'
            '{"TimeCreated":"2026-12-11T14:01:00Z","EventID":4720,"Computer":"DC01","TargetUserName":"backdoor"},'
            '{"TimeCreated":"2026-12-11T14:02:00Z","EventID":4732,"Computer":"DC01","TargetUserName":"backdoor"},'
            '{"TimeCreated":"2026-12-11T14:03:00Z","EventID":4672,"Computer":"DC01","TargetUserName":"SYSTEM"},'
            '{"TimeCreated":"2026-12-11T14:04:00Z","EventID":4688,"Computer":"DC01","TargetUserName":"SYSTEM"},'
            '{"TimeCreated":"2026-12-11T14:05:00Z","EventID":4728,"Computer":"DC01","TargetUserName":"ops_admin"}]',
            encoding="utf-8",
        )
        job = ingest_file(db, win_log, "windows_sec.json", source_type="windows_security")
        assert job.parsed_events == 6
        assert db.query(Alert).filter(Alert.rule_name == "Account Lockout Monitoring").count() == 1
        assert db.query(Alert).filter(Alert.rule_name == "Privileged Account Changes").count() >= 2
    finally:
        db.close()
