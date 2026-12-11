from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import unquote

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import utc_now
from app.models.models import Alert, AlertEvidence, AuditLog, DetectionRule, Event

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "rule_key": "ssh_bruteforce",
        "name": "SSH Brute-Force Detection",
        "description": "Detects repeated SSH authentication failures from the same source IP within a configurable time window.",
        "severity": "High",
        "enabled": True,
        "threshold": 5,
        "window_minutes": 5,
        "distinct_target_threshold": None,
        "config_json": json.dumps({"event_actions": ["ssh_login", "ssh_invalid_user", "pam_authentication"]}),
    },
    {
        "rule_key": "password_spraying",
        "name": "Password Spraying Detection",
        "description": "Detects a single source IP attempting failed authentication across multiple distinct usernames within a window.",
        "severity": "Critical",
        "enabled": True,
        "threshold": 10,
        "window_minutes": 10,
        "distinct_target_threshold": 5,
        "config_json": json.dumps({"event_category": "authentication"}),
    },
    {
        "rule_key": "repeated_failed_login",
        "name": "Repeated Failed Login Detection",
        "description": "Identifies user accounts experiencing repeated failed authentication across one or more source IPs.",
        "severity": "Medium",
        "enabled": True,
        "threshold": 5,
        "window_minutes": 15,
        "distinct_target_threshold": None,
        "config_json": json.dumps({"event_category": "authentication"}),
    },
    {
        "rule_key": "success_after_failures",
        "name": "Successful Login After Multiple Failures",
        "description": "Detects a successful authentication following multiple failed attempts from the same IP and for the same username.",
        "severity": "High",
        "enabled": True,
        "threshold": 3,
        "window_minutes": 15,
        "distinct_target_threshold": None,
        "config_json": json.dumps({"event_category": "authentication"}),
    },
    {
        "rule_key": "suspicious_web_requests",
        "name": "Suspicious Web Requests",
        "description": "Detects SQL injection indicators, path traversal, sensitive file probing, and excessive HTTP 401/403/404 responses.",
        "severity": "High",
        "enabled": True,
        "threshold": 10,
        "window_minutes": 5,
        "distinct_target_threshold": None,
        "config_json": json.dumps(
            {
                "sqli_patterns": [
                    r"(\bunion\b.*\bselect\b|\bor\b\s+1\s*=\s*1|\bselect\b.*\bfrom\b|sleep\(\d+\)|waitfor\s+delay|'--|/\*.*\*/)",
                ],
                "traversal_patterns": [r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)"],
                "sensitive_paths": [
                    r"(/\.env|/\.git|/etc/passwd|/wp-login\.php|/phpmyadmin|/admin/config|/config\.php|/\.aws/credentials|/server-status)"
                ],
                "error_status_codes": [401, 403, 404],
            }
        ),
    },
    {
        "rule_key": "windows_account_lockout",
        "name": "Account Lockout Monitoring",
        "description": "Detects Windows account lockout events using Windows Security Event ID 4740.",
        "severity": "High",
        "enabled": True,
        "threshold": 1,
        "window_minutes": 60,
        "distinct_target_threshold": None,
        "config_json": json.dumps({"windows_event_ids": [4740]}),
    },
    {
        "rule_key": "privileged_account_changes",
        "name": "Privileged Account Changes",
        "description": "Detects Windows account creation (4720), privileged group membership changes (4728, 4732), and service installation (7045).",
        "severity": "High",
        "enabled": True,
        "threshold": 1,
        "window_minutes": 60,
        "distinct_target_threshold": None,
        "config_json": json.dumps({"windows_event_ids": [4720, 4728, 4732, 7045]}),
    },
]


def seed_default_rules(db: Session) -> None:
    existing = {r.rule_key: r for r in db.scalars(select(DetectionRule)).all()}
    added = False
    for rule_def in DEFAULT_RULES:
        if rule_def["rule_key"] not in existing:
            db.add(DetectionRule(**rule_def))
            added = True
    if added:
        db.commit()


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _window_bucket(ts: datetime, window_minutes: int) -> str:
    utc_ts = _ensure_utc(ts)
    epoch_seconds = int(utc_ts.timestamp())
    bucket_seconds = max(window_minutes, 1) * 60
    bucket_start = (epoch_seconds // bucket_seconds) * bucket_seconds
    return datetime.fromtimestamp(bucket_start, tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")


class DetectionEngine:
    """Rule-based detection engine backed exclusively by persisted SQLite events."""

    def evaluate_events(self, db: Session, event_ids: list[int] | None = None) -> list[Alert]:
        seed_default_rules(db)
        rules = {
            r.rule_key: r
            for r in db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))).all()
        }
        if not rules:
            return []

        if event_ids is not None and not event_ids:
            return []

        if event_ids:
            target_events = list(
                db.scalars(select(Event).where(Event.id.in_(event_ids)).order_by(Event.timestamp.asc())).all()
            )
        else:
            target_events = list(db.scalars(select(Event).order_by(Event.timestamp.asc())).all())

        if not target_events:
            return []

        min_ts = min(_ensure_utc(e.timestamp) for e in target_events)
        max_ts = max(_ensure_utc(e.timestamp) for e in target_events)
        max_window = max(r.window_minutes for r in rules.values())
        query_start = min_ts - timedelta(minutes=max_window)
        query_end = max_ts + timedelta(minutes=max_window)

        context_events = list(
            db.scalars(
                select(Event)
                .where(Event.timestamp >= query_start, Event.timestamp <= query_end)
                .order_by(Event.timestamp.asc())
            ).all()
        )

        generated_or_updated: list[Alert] = []

        if "ssh_bruteforce" in rules:
            generated_or_updated.extend(self._eval_ssh_bruteforce(db, rules["ssh_bruteforce"], context_events))
        if "password_spraying" in rules:
            generated_or_updated.extend(self._eval_password_spraying(db, rules["password_spraying"], context_events))
        if "repeated_failed_login" in rules:
            generated_or_updated.extend(self._eval_repeated_failed_login(db, rules["repeated_failed_login"], context_events))
        if "success_after_failures" in rules:
            generated_or_updated.extend(self._eval_success_after_failures(db, rules["success_after_failures"], context_events))
        if "suspicious_web_requests" in rules:
            generated_or_updated.extend(self._eval_suspicious_web(db, rules["suspicious_web_requests"], context_events))
        if "windows_account_lockout" in rules:
            generated_or_updated.extend(self._eval_windows_event_ids(db, rules["windows_account_lockout"], target_events))
        if "privileged_account_changes" in rules:
            generated_or_updated.extend(self._eval_windows_event_ids(db, rules["privileged_account_changes"], target_events))

        builtin_keys = {r["rule_key"] for r in DEFAULT_RULES}
        for rule_key, custom_rule in rules.items():
            if rule_key not in builtin_keys:
                generated_or_updated.extend(self._eval_custom_rule(db, custom_rule, context_events))

        db.commit()
        unique_alerts: dict[int, Alert] = {}
        for alert in generated_or_updated:
            unique_alerts[alert.id] = alert
        return list(unique_alerts.values())

    def _upsert_alert(
        self,
        db: Session,
        rule: DetectionRule,
        dedup_key: str,
        source_ip: str | None,
        affected_username: str | None,
        evidence_events: list[Event],
        description: str,
        severity_override: str | None = None,
    ) -> Alert | None:
        # Never generate an alert without supporting event evidence
        if not evidence_events:
            return None

        ordered = sorted(evidence_events, key=lambda e: _ensure_utc(e.timestamp))
        first_seen = _ensure_utc(ordered[0].timestamp)
        last_seen = _ensure_utc(ordered[-1].timestamp)
        severity = severity_override or rule.severity

        existing = db.scalar(select(Alert).where(Alert.dedup_key == dedup_key))
        if not existing and ":" in dedup_key:
            entity_prefix = dedup_key.rsplit(":", 1)[0]
            window_delta = timedelta(minutes=max(rule.window_minutes, 1))
            candidates = list(
                db.scalars(
                    select(Alert).where(Alert.detection_rule_id == rule.id)
                ).all()
            )
            for cand in candidates:
                if not cand.dedup_key.startswith(f"{entity_prefix}:"):
                    continue
                c_first = _ensure_utc(cand.first_seen)
                c_last = _ensure_utc(cand.last_seen)
                if first_seen - window_delta <= c_last and last_seen + window_delta >= c_first:
                    existing = cand
                    break
        if existing:
            existing_event_ids = {
                link.event_id
                for link in db.scalars(select(AlertEvidence).where(AlertEvidence.alert_id == existing.id)).all()
            }
            new_links_added = 0
            for ev in ordered:
                if ev.id not in existing_event_ids:
                    db.add(AlertEvidence(alert_id=existing.id, event_id=ev.id))
                    existing_event_ids.add(ev.id)
                    new_links_added += 1

            total_evidence = len(existing_event_ids)
            if total_evidence > existing.event_count:
                existing.event_count = total_evidence
                existing.description = description
            if first_seen < _ensure_utc(existing.first_seen):
                existing.first_seen = first_seen
            if last_seen > _ensure_utc(existing.last_seen):
                existing.last_seen = last_seen
            if new_links_added > 0:
                existing.detection_timestamp = utc_now()
            db.flush()
            return existing if new_links_added > 0 else None

        alert = Alert(
            detection_rule_id=rule.id,
            rule_name=rule.name,
            severity=severity,
            source_ip=source_ip,
            affected_username=affected_username,
            event_count=len({e.id for e in ordered}),
            first_seen=first_seen,
            last_seen=last_seen,
            description=description,
            dedup_key=dedup_key,
            detection_timestamp=utc_now(),
            status="New",
        )
        db.add(alert)
        db.flush()

        seen_ids: set[int] = set()
        for ev in ordered:
            if ev.id not in seen_ids:
                db.add(AlertEvidence(alert_id=alert.id, event_id=ev.id))
                seen_ids.add(ev.id)

        db.add(
            AuditLog(
                action="alert_created",
                entity_type="alert",
                entity_id=str(alert.id),
                actor="DetectionEngine",
                details=f"Rule '{rule.rule_key}' triggered with {len(seen_ids)} evidence events.",
            )
        )
        db.flush()
        return alert

    def _eval_ssh_bruteforce(self, db: Session, rule: DetectionRule, events: list[Event]) -> list[Alert]:
        ssh_actions = {"ssh_login", "ssh_invalid_user", "pam_authentication"}
        by_ip: dict[str, list[Event]] = defaultdict(list)
        for ev in events:
            if (
                ev.source_ip
                and ev.event_category == "authentication"
                and ev.event_outcome == "failure"
                and (ev.event_action in ssh_actions or (ev.protocol and "ssh" in ev.protocol.lower()))
            ):
                by_ip[ev.source_ip].append(ev)

        alerts: list[Alert] = []
        window = timedelta(minutes=rule.window_minutes)
        for ip, ip_events in by_ip.items():
            ip_events.sort(key=lambda e: _ensure_utc(e.timestamp))
            left = 0
            for right in range(len(ip_events)):
                while _ensure_utc(ip_events[right].timestamp) - _ensure_utc(ip_events[left].timestamp) > window:
                    left += 1
                cluster = ip_events[left : right + 1]
                if len(cluster) >= rule.threshold:
                    users = sorted({e.username for e in cluster if e.username})
                    bucket = _window_bucket(cluster[0].timestamp, rule.window_minutes)
                    dedup_key = f"{rule.rule_key}:{ip}:{bucket}"
                    desc = (
                        f"Detected {len(cluster)} failed SSH authentication attempts from {ip} "
                        f"within {rule.window_minutes} minutes"
                        + (f" targeting usernames: {', '.join(users[:10])}." if users else ".")
                    )
                    alert = self._upsert_alert(
                        db=db,
                        rule=rule,
                        dedup_key=dedup_key,
                        source_ip=ip,
                        affected_username=", ".join(users[:5]) if users else None,
                        evidence_events=cluster,
                        description=desc,
                    )
                    if alert:
                        alerts.append(alert)
        return alerts

    def _eval_password_spraying(self, db: Session, rule: DetectionRule, events: list[Event]) -> list[Alert]:
        by_ip: dict[str, list[Event]] = defaultdict(list)
        for ev in events:
            if ev.source_ip and ev.event_category == "authentication" and ev.event_outcome == "failure":
                by_ip[ev.source_ip].append(ev)

        alerts: list[Alert] = []
        window = timedelta(minutes=rule.window_minutes)
        min_users = rule.distinct_target_threshold or 5

        for ip, ip_events in by_ip.items():
            ip_events.sort(key=lambda e: _ensure_utc(e.timestamp))
            left = 0
            for right in range(len(ip_events)):
                while _ensure_utc(ip_events[right].timestamp) - _ensure_utc(ip_events[left].timestamp) > window:
                    left += 1
                cluster = ip_events[left : right + 1]
                distinct_users = sorted({e.username for e in cluster if e.username})
                if len(cluster) >= rule.threshold and len(distinct_users) >= min_users:
                    bucket = _window_bucket(cluster[0].timestamp, rule.window_minutes)
                    dedup_key = f"{rule.rule_key}:{ip}:{bucket}"
                    desc = (
                        f"Password spraying pattern detected from {ip}: {len(cluster)} failed attempts "
                        f"across {len(distinct_users)} distinct usernames ({', '.join(distinct_users[:8])}) "
                        f"within {rule.window_minutes} minutes."
                    )
                    alert = self._upsert_alert(
                        db=db,
                        rule=rule,
                        dedup_key=dedup_key,
                        source_ip=ip,
                        affected_username=f"{len(distinct_users)} accounts ({', '.join(distinct_users[:4])})",
                        evidence_events=cluster,
                        description=desc,
                    )
                    if alert:
                        alerts.append(alert)
        return alerts

    def _eval_repeated_failed_login(self, db: Session, rule: DetectionRule, events: list[Event]) -> list[Alert]:
        by_user: dict[str, list[Event]] = defaultdict(list)
        for ev in events:
            if ev.username and ev.event_category == "authentication" and ev.event_outcome == "failure":
                by_user[ev.username].append(ev)

        alerts: list[Alert] = []
        window = timedelta(minutes=rule.window_minutes)
        for username, user_events in by_user.items():
            user_events.sort(key=lambda e: _ensure_utc(e.timestamp))
            left = 0
            for right in range(len(user_events)):
                while _ensure_utc(user_events[right].timestamp) - _ensure_utc(user_events[left].timestamp) > window:
                    left += 1
                cluster = user_events[left : right + 1]
                if len(cluster) >= rule.threshold:
                    ips = sorted({e.source_ip for e in cluster if e.source_ip})
                    bucket = _window_bucket(cluster[0].timestamp, rule.window_minutes)
                    dedup_key = f"{rule.rule_key}:{username}:{bucket}"
                    desc = (
                        f"Account '{username}' experienced {len(cluster)} failed login attempts "
                        f"within {rule.window_minutes} minutes"
                        + (f" from source IPs: {', '.join(ips[:8])}." if ips else ".")
                    )
                    alert = self._upsert_alert(
                        db=db,
                        rule=rule,
                        dedup_key=dedup_key,
                        source_ip=ips[0] if len(ips) == 1 else (", ".join(ips[:3]) if ips else None),
                        affected_username=username,
                        evidence_events=cluster,
                        description=desc,
                    )
                    if alert:
                        alerts.append(alert)
        return alerts

    def _eval_success_after_failures(self, db: Session, rule: DetectionRule, events: list[Event]) -> list[Alert]:
        by_pair: dict[tuple[str, str], list[Event]] = defaultdict(list)
        for ev in events:
            if ev.source_ip and ev.username and ev.event_category == "authentication":
                by_pair[(ev.source_ip, ev.username)].append(ev)

        alerts: list[Alert] = []
        window = timedelta(minutes=rule.window_minutes)
        for (ip, username), pair_events in by_pair.items():
            pair_events.sort(key=lambda e: _ensure_utc(e.timestamp))
            failures: list[Event] = []
            for ev in pair_events:
                ts = _ensure_utc(ev.timestamp)
                if ev.event_outcome == "failure":
                    failures.append(ev)
                elif ev.event_outcome == "success":
                    recent_failures = [f for f in failures if ts - _ensure_utc(f.timestamp) <= window]
                    if len(recent_failures) >= rule.threshold:
                        evidence = recent_failures + [ev]
                        bucket = _window_bucket(ts, rule.window_minutes)
                        dedup_key = f"{rule.rule_key}:{ip}:{username}:{bucket}"
                        desc = (
                            f"Successful login for '{username}' from {ip} following "
                            f"{len(recent_failures)} failed attempts within {rule.window_minutes} minutes."
                        )
                        alert = self._upsert_alert(
                            db=db,
                            rule=rule,
                            dedup_key=dedup_key,
                            source_ip=ip,
                            affected_username=username,
                            evidence_events=evidence,
                            description=desc,
                        )
                        if alert:
                            alerts.append(alert)
                    failures.clear()
        return alerts

    def _eval_suspicious_web(self, db: Session, rule: DetectionRule, events: list[Event]) -> list[Alert]:
        cfg = json.loads(rule.config_json) if rule.config_json else {}
        sqli_res = [re.compile(p, re.IGNORECASE) for p in cfg.get("sqli_patterns", [])]
        trav_res = [re.compile(p, re.IGNORECASE) for p in cfg.get("traversal_patterns", [])]
        sens_res = [re.compile(p, re.IGNORECASE) for p in cfg.get("sensitive_paths", [])]
        error_codes = set(cfg.get("error_status_codes", [401, 403, 404]))

        alerts: list[Alert] = []
        indicator_by_ip_bucket: dict[tuple[str, str], tuple[set[str], list[Event]]] = defaultdict(lambda: (set(), []))
        error_by_ip_code: dict[tuple[str, int], list[Event]] = defaultdict(list)

        for ev in events:
            if ev.event_category != "web" or not ev.source_ip:
                continue
            url_decoded = unquote(ev.requested_url or "")
            matched_kinds: list[str] = []
            if any(rx.search(url_decoded) for rx in sqli_res):
                matched_kinds.append("SQL injection indicator")
            if any(rx.search(url_decoded) for rx in trav_res):
                matched_kinds.append("Path traversal indicator")
            if any(rx.search(url_decoded) for rx in sens_res):
                matched_kinds.append("Sensitive file probing")

            if matched_kinds:
                bucket = _window_bucket(ev.timestamp, rule.window_minutes)
                kinds, ev_list = indicator_by_ip_bucket[(ev.source_ip, bucket)]
                kinds.update(matched_kinds)
                ev_list.append(ev)

            if ev.http_status in error_codes:
                error_by_ip_code[(ev.source_ip, int(ev.http_status))].append(ev)

        for (ip, bucket), (kinds, ev_list) in indicator_by_ip_bucket.items():
            ev_list.sort(key=lambda e: _ensure_utc(e.timestamp))
            dedup_key = f"{rule.rule_key}:indicators:{ip}:{bucket}"
            desc = (
                f"Suspicious web request indicators observed from {ip} "
                f"({', '.join(sorted(kinds))}) across {len(ev_list)} request(s). "
                "Requires analyst investigation; indicators do not prove exploitation."
            )
            alert = self._upsert_alert(
                db=db,
                rule=rule,
                dedup_key=dedup_key,
                source_ip=ip,
                affected_username=None,
                evidence_events=ev_list,
                description=desc,
                severity_override="High" if "SQL injection indicator" in kinds else "Medium",
            )
            if alert:
                alerts.append(alert)

        window = timedelta(minutes=rule.window_minutes)
        for (ip, status_code), code_events in error_by_ip_code.items():
            code_events.sort(key=lambda e: _ensure_utc(e.timestamp))
            left = 0
            for right in range(len(code_events)):
                while _ensure_utc(code_events[right].timestamp) - _ensure_utc(code_events[left].timestamp) > window:
                    left += 1
                cluster = code_events[left : right + 1]
                if len(cluster) >= rule.threshold:
                    bucket = _window_bucket(cluster[0].timestamp, rule.window_minutes)
                    dedup_key = f"{rule.rule_key}:http{status_code}:{ip}:{bucket}"
                    desc = (
                        f"Excessive HTTP {status_code} responses ({len(cluster)} requests in {rule.window_minutes} min) "
                        f"for source IP {ip}. Indicator of automated scanning or unauthorized probing."
                    )
                    alert = self._upsert_alert(
                        db=db,
                        rule=rule,
                        dedup_key=dedup_key,
                        source_ip=ip,
                        affected_username=None,
                        evidence_events=cluster,
                        description=desc,
                        severity_override="Medium",
                    )
                    if alert:
                        alerts.append(alert)
        return alerts

    def _eval_windows_event_ids(self, db: Session, rule: DetectionRule, events: list[Event]) -> list[Alert]:
        cfg = json.loads(rule.config_json) if rule.config_json else {}
        target_ids = set(cfg.get("windows_event_ids", []))
        if not target_ids:
            return []

        grouped: dict[tuple[int, str, str], list[Event]] = defaultdict(list)
        for ev in events:
            if ev.windows_event_id in target_ids:
                bucket = _window_bucket(ev.timestamp, rule.window_minutes)
                user_key = ev.username or ev.hostname or "unknown"
                grouped[(ev.windows_event_id, user_key, bucket)].append(ev)

        alerts: list[Alert] = []
        for (eid, user_key, bucket), ev_list in grouped.items():
            if len(ev_list) < rule.threshold:
                continue
            dedup_key = f"{rule.rule_key}:{eid}:{user_key}:{bucket}"
            ips = sorted({e.source_ip for e in ev_list if e.source_ip})
            if eid == 4740:
                desc = f"Windows account lockout (Event ID 4740) detected for account '{user_key}'."
                sev = rule.severity
            elif eid == 4720:
                desc = f"Windows user account created (Event ID 4720) for '{user_key}'."
                sev = "High"
            elif eid in {4728, 4732}:
                desc = f"Privileged security group membership change (Event ID {eid}) involving '{user_key}'."
                sev = "Critical"
            elif eid == 7045:
                desc = f"New Windows service installed (Event ID 7045) on host '{ev_list[0].hostname or 'unknown'}'."
                sev = "High"
            else:
                desc = f"Windows security event ID {eid} detected for '{user_key}'."
                sev = rule.severity

            alert = self._upsert_alert(
                db=db,
                rule=rule,
                dedup_key=dedup_key,
                source_ip=ips[0] if ips else None,
                affected_username=ev_list[0].username,
                evidence_events=ev_list,
                description=desc,
                severity_override=sev,
            )
            if alert:
                alerts.append(alert)
        return alerts

    def _eval_custom_rule(self, db: Session, rule: DetectionRule, events: list[Event]) -> list[Alert]:
        try:
            cfg = json.loads(rule.config_json) if rule.config_json else {}
        except json.JSONDecodeError:
            cfg = {}

        target_category = cfg.get("event_category")
        target_outcome = cfg.get("event_outcome")
        keyword = (cfg.get("keyword") or "").strip().lower()

        matching: list[Event] = []
        for ev in events:
            if target_category and ev.event_category != target_category:
                continue
            if target_outcome and target_outcome != "any" and ev.event_outcome != target_outcome:
                continue
            if keyword:
                haystack = " ".join(
                    filter(None, [ev.event_action, ev.requested_url, ev.username, ev.source_ip, ev.hostname])
                ).lower()
                if keyword not in haystack:
                    continue
            matching.append(ev)

        if not matching:
            return []

        by_entity: dict[str, list[Event]] = defaultdict(list)
        for ev in matching:
            entity = ev.source_ip or ev.username or ev.hostname or "global"
            by_entity[entity].append(ev)

        alerts: list[Alert] = []
        window = timedelta(minutes=rule.window_minutes)
        for entity, entity_events in by_entity.items():
            entity_events.sort(key=lambda e: _ensure_utc(e.timestamp))
            left = 0
            for right in range(len(entity_events)):
                while _ensure_utc(entity_events[right].timestamp) - _ensure_utc(entity_events[left].timestamp) > window:
                    left += 1
                cluster = entity_events[left : right + 1]
                if len(cluster) >= rule.threshold:
                    bucket = _window_bucket(cluster[0].timestamp, rule.window_minutes)
                    dedup_key = f"{rule.rule_key}:{entity}:{bucket}"
                    ips = sorted({e.source_ip for e in cluster if e.source_ip})
                    users = sorted({e.username for e in cluster if e.username})
                    desc = (
                        f"Custom rule '{rule.name}' matched {len(cluster)} event(s) for '{entity}' "
                        f"within {rule.window_minutes} minutes."
                    )
                    alert = self._upsert_alert(
                        db=db,
                        rule=rule,
                        dedup_key=dedup_key,
                        source_ip=ips[0] if ips else None,
                        affected_username=users[0] if users else None,
                        evidence_events=cluster,
                        description=desc,
                    )
                    if alert:
                        alerts.append(alert)
        return alerts
