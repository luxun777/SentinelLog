from __future__ import annotations

import json
from pathlib import Path

from app.parsers.factory import detect_source_type
from app.parsers.linux_auth import LinuxAuthParser
from app.parsers.web_access import WebAccessParser
from app.parsers.windows_security import WindowsSecurityParser


def test_linux_ssh_failed_and_accepted_parsing():
    parser = LinuxAuthParser()

    failed_line = "Dec 11 08:12:01 auth-gw sshd[4412]: Failed password for invalid user admin from 203.0.113.45 port 55210 ssh2"
    res_fail = parser.parse_line(failed_line, 1)
    assert res_fail.ok
    assert res_fail.event is not None
    assert res_fail.event.source_ip == "203.0.113.45"
    assert res_fail.event.username == "admin"
    assert res_fail.event.hostname == "auth-gw"
    assert res_fail.event.event_category == "authentication"
    assert res_fail.event.event_action == "ssh_login"
    assert res_fail.event.event_outcome == "failure"
    assert res_fail.event.protocol == "ssh2"
    assert res_fail.event.raw_log == failed_line

    accepted_line = "2026-12-11T08:15:30Z auth-gw sshd[4418]: Accepted publickey for deploy from 198.51.100.12 port 40122 ssh2"
    res_ok = parser.parse_line(accepted_line, 2)
    assert res_ok.ok
    assert res_ok.event is not None
    assert res_ok.event.source_ip == "198.51.100.12"
    assert res_ok.event.username == "deploy"
    assert res_ok.event.event_outcome == "success"
    assert res_ok.event.timestamp.tzinfo is not None


def test_linux_malformed_lines_record_errors():
    parser = LinuxAuthParser()

    bad_line = "this is completely corrupted log text without syslog header"
    res = parser.parse_line(bad_line, 7)
    assert not res.ok
    assert res.event is None
    assert res.error_reason is not None
    assert "syslog" in res.error_reason.lower()

    bad_ip_line = "Dec 11 08:12:01 auth-gw sshd[4412]: Failed password for root from 999.999.1.1 port 22 ssh2"
    res_ip = parser.parse_line(bad_ip_line, 8)
    assert not res_ip.ok
    assert "malformed source ip" in (res_ip.error_reason or "").lower()


def test_apache_and_nginx_log_parsing():
    apache_parser = WebAccessParser("apache_access")
    line = '198.51.100.77 - analyst [11/Dec/2026:08:20:00 +0000] "GET /admin/.env HTTP/1.1" 404 512 "-" "curl/8.0"'
    res = apache_parser.parse_line(line, 1)
    assert res.ok
    assert res.event is not None
    assert res.event.source_type == "apache_access"
    assert res.event.source_ip == "198.51.100.77"
    assert res.event.username == "analyst"
    assert res.event.http_method == "GET"
    assert res.event.requested_url == "/admin/.env"
    assert res.event.http_status == 404
    assert res.event.event_outcome == "failure"

    nginx_parser = WebAccessParser("nginx_access")
    ok_line = '10.0.0.15 - - [11/Dec/2026:08:21:00 +0000] "POST /api/login HTTP/1.1" 200 1024 "https://app.local" "Mozilla/5.0"'
    res_ok = nginx_parser.parse_line(ok_line, 2)
    assert res_ok.ok
    assert res_ok.event is not None
    assert res_ok.event.source_type == "nginx_access"
    assert res_ok.event.username is None
    assert res_ok.event.http_status == 200
    assert res_ok.event.event_outcome == "success"

    bad_web = '10.0.0.15 - - [bad-ts] "GET / HTTP/1.1" 200 100'
    res_bad = nginx_parser.parse_line(bad_web, 3)
    assert not res_bad.ok
    assert "timestamp" in (res_bad.error_reason or "").lower()


def test_windows_security_json_and_csv_parsing(tmp_path: Path):
    parser = WindowsSecurityParser()

    json_file = tmp_path / "win_events.json"
    records = [
        {
            "TimeCreated": "2026-12-11T09:00:00Z",
            "EventID": 4625,
            "Computer": "WIN-DC01",
            "TargetUserName": "svc_backup",
            "IpAddress": "192.0.2.50",
        },
        {
            "TimeCreated": "2026-12-11T09:02:00Z",
            "EventID": 4740,
            "Computer": "WIN-DC01",
            "TargetUserName": "svc_backup",
        },
        {
            "TimeCreated": "2026-12-11T09:05:00Z",
            "EventID": 4720,
            "Computer": "WIN-DC01",
            "TargetUserName": "shadow_admin",
        },
        {
            "TimeCreated": "2026-12-11T09:06:00Z",
            "EventID": "not_an_int",
            "Computer": "WIN-DC01",
        },
    ]
    json_file.write_text(json.dumps(records), encoding="utf-8")

    results = list(parser.iter_file(json_file))
    assert len(results) == 4
    assert results[0].ok and results[0].event.windows_event_id == 4625 and results[0].event.event_outcome == "failure"
    assert results[1].ok and results[1].event.windows_event_id == 4740 and results[1].event.event_action == "account_locked_out"
    assert results[2].ok and results[2].event.windows_event_id == 4720 and results[2].event.event_action == "account_created"
    assert not results[3].ok and "EventID" in (results[3].error_reason or "")

    csv_file = tmp_path / "win_events.csv"
    csv_file.write_text(
        "TimeCreated,EventID,Computer,TargetUserName,IpAddress\n"
        "2026-12-11T09:10:00Z,4624,WIN-WS01,jdoe,10.10.1.25\n"
        "2026-12-11T09:11:00Z,7045,WIN-WS01,SYSTEM,\n",
        encoding="utf-8",
    )
    csv_results = list(parser.iter_file(csv_file))
    assert len(csv_results) == 2
    assert csv_results[0].ok and csv_results[0].event.event_outcome == "success"
    assert csv_results[1].ok and csv_results[1].event.windows_event_id == 7045


def test_source_type_auto_detection(tmp_path: Path):
    f1 = tmp_path / "sample.log"
    f1.write_text('198.51.100.10 - - [11/Dec/2026:08:20:00 +0000] "GET /index.html HTTP/1.1" 200 123\n', encoding="utf-8")
    assert detect_source_type(f1) == "apache_access"

    f2 = tmp_path / "auth.log"
    f2.write_text("Dec 11 08:12:01 host sshd[123]: Failed password for root from 203.0.113.5 port 22 ssh2\n", encoding="utf-8")
    assert detect_source_type(f2) == "linux_auth"
