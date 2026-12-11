from __future__ import annotations

from pathlib import Path
from app.models.models import Alert, Event, RawLog
from app.parsers.linux_auth import LinuxAuthParser

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "real_linux_auth.log"


def test_pam_auth_failure_extracts_rhost_and_user():
    parser = LinuxAuthParser()
    line = (
        "Dec  5 09:06:00 prod-bastion sshd[14100]: pam_unix(sshd:auth): "
        "authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.44  user=deploy"
    )
    res = parser.parse_line(line, 11)
    assert res.ok
    assert res.event is not None
    assert res.event.source_ip == "198.51.100.44"
    assert res.event.username == "deploy"
    assert res.event.event_outcome == "failure"
    assert res.event.event_action == "pam_authentication"


def test_real_linux_auth_log_end_to_end_ingestion_and_detection(test_env):
    client = test_env["client"]
    db = test_env["SessionLocal"]()
    try:
        raw_lines = [ln for ln in FIXTURE_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(raw_lines) == 24

        with FIXTURE_PATH.open("rb") as fh:
            resp = client.post(
                "/api/ingestion/upload",
                files={"files": ("auth.log", fh, "text/plain")},
                data={"source_type": "linux_auth"},
            )
        assert resp.status_code == 201
        jobs = resp.json()
        assert len(jobs) == 1
        job = jobs[0]

        # Exact input vs parsed count verification
        assert job["total_lines"] == 24
        assert job["parsed_events"] == 23
        assert job["failed_lines"] == 1
        assert job["duplicate_events"] == 0
        assert job["status"] == "completed_with_errors"

        # Verify SQLite persistence directly
        assert db.query(Event).count() == 23
        assert db.query(RawLog).count() == 23

        # Verify parsing error recorded for line 24
        job_detail = client.get(f"/api/ingestion/jobs/{job['id']}").json()
        assert len(job_detail["parsing_errors"]) == 1
        assert job_detail["parsing_errors"][0]["line_number"] == 24

        # Verify brute-force alerts (45.33.32.156 crossed 09:05 boundary -> still 1 alert, 8 evidence events;
        # 198.51.100.44 -> 1 alert, 6 evidence events including PAM failure)
        bf_alerts = (
            db.query(Alert)
            .filter(Alert.rule_name == "SSH Brute-Force Detection")
            .order_by(Alert.source_ip.asc())
            .all()
        )
        assert len(bf_alerts) == 2

        by_ip = {a.source_ip: a for a in bf_alerts}
        assert "45.33.32.156" in by_ip
        assert by_ip["45.33.32.156"].event_count == 8
        assert len(by_ip["45.33.32.156"].evidence_links) == 8

        assert "198.51.100.44" in by_ip
        assert by_ip["198.51.100.44"].event_count == 6
        assert len(by_ip["198.51.100.44"].evidence_links) == 6

        # Verify success-after-failures & repeated-failed-login alerts for deploy
        saf_alerts = db.query(Alert).filter(Alert.rule_name == "Successful Login After Multiple Failures").all()
        assert len(saf_alerts) == 1
        assert saf_alerts[0].source_ip == "198.51.100.44"
        assert saf_alerts[0].affected_username == "deploy"
        assert saf_alerts[0].event_count == 7

        rfl_alerts = db.query(Alert).filter(Alert.rule_name == "Repeated Failed Login Detection").all()
        assert len(rfl_alerts) == 1
        assert rfl_alerts[0].affected_username == "deploy"
        assert rfl_alerts[0].event_count == 6

        # Verify analytics API reflects actual persisted rows
        overview = client.get("/api/analytics/overview").json()
        assert overview["metrics"]["total_events"] == 23
        assert overview["metrics"]["failed_logins"] == 14
        assert overview["metrics"]["successful_logins"] == 3
        assert overview["metrics"]["active_alerts"] == 4
    finally:
        db.close()
