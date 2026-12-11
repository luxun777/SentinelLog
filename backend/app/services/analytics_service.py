from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import Select, case, desc, func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import classify_ip
from app.models.models import Alert, AlertEvidence, Event


def _to_utc_iso(value: datetime | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        dt = value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def resolve_time_bounds(
    time_range: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
) -> tuple[datetime | None, datetime | None]:
    now = datetime.now(timezone.utc)
    if start_date or end_date:
        s = start_date.astimezone(timezone.utc) if start_date and start_date.tzinfo else (
            start_date.replace(tzinfo=timezone.utc) if start_date else None
        )
        e = end_date.astimezone(timezone.utc) if end_date and end_date.tzinfo else (
            end_date.replace(tzinfo=timezone.utc) if end_date else None
        )
        return s, e

    if time_range == "24h":
        return now - timedelta(hours=24), now
    if time_range == "7d":
        return now - timedelta(days=7), now
    if time_range == "30d":
        return now - timedelta(days=30), now
    return None, None


def _apply_event_filters(
    stmt: Select,
    start_dt: datetime | None,
    end_dt: datetime | None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
) -> Select:
    if start_dt:
        stmt = stmt.where(Event.timestamp >= start_dt)
    if end_dt:
        stmt = stmt.where(Event.timestamp <= end_dt)
    if source_ip:
        stmt = stmt.where(Event.source_ip == source_ip.strip())
    if username:
        stmt = stmt.where(Event.username == username.strip())
    if event_type:
        stmt = stmt.where(
            (Event.event_category == event_type.strip()) | (Event.source_type == event_type.strip())
        )
    return stmt


def get_overview_analytics(
    db: Session,
    time_range: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
) -> dict[str, Any]:
    start_dt, end_dt = resolve_time_bounds(time_range, start_date, end_date)

    base_filter = _apply_event_filters(select(Event), start_dt, end_dt, source_ip, username, event_type).subquery()

    total_events = db.scalar(select(func.count()).select_from(base_filter)) or 0
    successful_logins = (
        db.scalar(
            select(func.count())
            .select_from(base_filter)
            .where(base_filter.c.event_category == "authentication", base_filter.c.event_outcome == "success")
        )
        or 0
    )
    failed_logins = (
        db.scalar(
            select(func.count())
            .select_from(base_filter)
            .where(base_filter.c.event_category == "authentication", base_filter.c.event_outcome == "failure")
        )
        or 0
    )
    unique_source_ips = (
        db.scalar(
            select(func.count(func.distinct(base_filter.c.source_ip)))
            .select_from(base_filter)
            .where(base_filter.c.source_ip.isnot(None))
        )
        or 0
    )

    alert_stmt = select(Alert)
    if start_dt:
        alert_stmt = alert_stmt.where(Alert.last_seen >= start_dt)
    if end_dt:
        alert_stmt = alert_stmt.where(Alert.first_seen <= end_dt)
    if source_ip:
        alert_stmt = alert_stmt.where(Alert.source_ip == source_ip.strip())
    if username:
        alert_stmt = alert_stmt.where(Alert.affected_username.ilike(f"%{username.strip()}%"))

    alerts = list(db.scalars(alert_stmt).all())
    active_alerts = sum(1 for a in alerts if a.status in {"New", "Investigating"})
    critical_alerts = sum(1 for a in alerts if a.severity == "Critical" and a.status in {"New", "Investigating"})

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for a in alerts:
        if a.severity in severity_counts:
            severity_counts[a.severity] += 1

    event_type_rows = db.execute(
        select(base_filter.c.event_category, func.count().label("count"))
        .group_by(base_filter.c.event_category)
        .order_by(desc("count"))
    ).all()

    top_suspicious_ips = get_top_ips(
        db,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        limit=5,
    )
    most_targeted_users = get_top_users(
        db,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        limit=5,
    )

    return {
        "metrics": {
            "total_events": total_events,
            "successful_logins": successful_logins,
            "failed_logins": failed_logins,
            "unique_source_ips": unique_source_ips,
            "active_alerts": active_alerts,
            "critical_alerts": critical_alerts,
        },
        "auth_success_vs_failure": [
            {"name": "Success", "count": successful_logins},
            {"name": "Failure", "count": failed_logins},
        ],
        "alert_severity_distribution": [
            {"severity": sev, "count": count} for sev, count in severity_counts.items()
        ],
        "event_type_distribution": [
            {"event_type": row[0], "count": row[1]} for row in event_type_rows
        ],
        "top_suspicious_ips": top_suspicious_ips,
        "most_targeted_accounts": most_targeted_users,
    }


def get_hourly_analytics(
    db: Session,
    time_range: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
) -> list[dict[str, Any]]:
    start_dt, end_dt = resolve_time_bounds(time_range, start_date, end_date)
    hour_expr = func.strftime("%Y-%m-%dT%H:00:00Z", Event.timestamp)

    stmt = select(
        hour_expr.label("hour"),
        func.count().label("total_events"),
        func.sum(
            case(
                ((Event.event_category == "authentication") & (Event.event_outcome == "success"), 1),
                else_=0,
            )
        ).label("successful_logins"),
        func.sum(
            case(
                ((Event.event_category == "authentication") & (Event.event_outcome == "failure"), 1),
                else_=0,
            )
        ).label("failed_logins"),
    )
    stmt = _apply_event_filters(stmt, start_dt, end_dt, source_ip, username, event_type)
    stmt = stmt.group_by(hour_expr).order_by(hour_expr.asc())

    rows = db.execute(stmt).all()
    return [
        {
            "hour": row.hour,
            "total_events": int(row.total_events or 0),
            "successful_logins": int(row.successful_logins or 0),
            "failed_logins": int(row.failed_logins or 0),
        }
        for row in rows
    ]


def get_top_ips(
    db: Session,
    time_range: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    start_dt, end_dt = resolve_time_bounds(time_range, start_date, end_date)
    stmt = select(
        Event.source_ip,
        func.count().label("total_events"),
        func.sum(case((Event.event_outcome == "failure", 1), else_=0)).label("failed_events"),
        func.sum(case((Event.event_outcome == "success", 1), else_=0)).label("success_events"),
        func.count(func.distinct(Event.username)).label("distinct_users"),
        func.min(Event.timestamp).label("first_seen"),
        func.max(Event.timestamp).label("last_seen"),
    ).where(Event.source_ip.isnot(None))

    stmt = _apply_event_filters(stmt, start_dt, end_dt, source_ip, username, event_type)
    stmt = stmt.group_by(Event.source_ip).order_by(desc("failed_events"), desc("total_events")).limit(limit)

    rows = db.execute(stmt).all()
    results = []
    for row in rows:
        ip_meta = classify_ip(row.source_ip)
        results.append(
            {
                "source_ip": row.source_ip,
                "classification": ip_meta["classification"],
                "is_private": ip_meta["is_private"],
                "total_events": int(row.total_events or 0),
                "failed_events": int(row.failed_events or 0),
                "success_events": int(row.success_events or 0),
                "distinct_users": int(row.distinct_users or 0),
                "first_seen": _to_utc_iso(row.first_seen),
                "last_seen": _to_utc_iso(row.last_seen),
            }
        )
    return results


def get_top_users(
    db: Session,
    time_range: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    start_dt, end_dt = resolve_time_bounds(time_range, start_date, end_date)
    stmt = select(
        Event.username,
        func.count().label("total_events"),
        func.sum(case((Event.event_outcome == "failure", 1), else_=0)).label("failed_logins"),
        func.sum(case((Event.event_outcome == "success", 1), else_=0)).label("successful_logins"),
        func.count(func.distinct(Event.source_ip)).label("distinct_ips"),
        func.min(Event.timestamp).label("first_seen"),
        func.max(Event.timestamp).label("last_seen"),
    ).where(Event.username.isnot(None))

    stmt = _apply_event_filters(stmt, start_dt, end_dt, source_ip, username, event_type)
    stmt = stmt.group_by(Event.username).order_by(desc("failed_logins"), desc("total_events")).limit(limit)

    rows = db.execute(stmt).all()
    return [
        {
            "username": row.username,
            "total_events": int(row.total_events or 0),
            "failed_logins": int(row.failed_logins or 0),
            "successful_logins": int(row.successful_logins or 0),
            "distinct_ips": int(row.distinct_ips or 0),
            "first_seen": _to_utc_iso(row.first_seen),
            "last_seen": _to_utc_iso(row.last_seen),
        }
        for row in rows
    ]


def get_ip_analysis(db: Session, ip_address: str, check_reputation: bool = False) -> dict[str, Any]:
    ip_meta = classify_ip(ip_address)
    if not ip_meta["is_valid"]:
        raise ValueError(f"Invalid IP address '{ip_address}'.")

    canonical_ip = str(ip_meta["ip"])
    events = list(
        db.scalars(
            select(Event).where(Event.source_ip == canonical_ip).order_by(Event.timestamp.asc())
        ).all()
    )

    total_events = len(events)
    failed_count = sum(1 for e in events if e.event_outcome == "failure")
    success_count = sum(1 for e in events if e.event_outcome == "success")

    user_counts: dict[str, int] = {}
    timeline_buckets: dict[str, dict[str, Any]] = {}
    for ev in events:
        if ev.username:
            user_counts[ev.username] = user_counts.get(ev.username, 0) + 1
        bucket = ev.timestamp.strftime("%Y-%m-%dT%H:00:00Z")
        if bucket not in timeline_buckets:
            timeline_buckets[bucket] = {"hour": bucket, "total": 0, "failures": 0, "successes": 0}
        timeline_buckets[bucket]["total"] += 1
        if ev.event_outcome == "failure":
            timeline_buckets[bucket]["failures"] += 1
        elif ev.event_outcome == "success":
            timeline_buckets[bucket]["successes"] += 1

    targeted_usernames = [
        {"username": u, "count": c}
        for u, c in sorted(user_counts.items(), key=lambda x: x[1], reverse=True)[:15]
    ]

    alerts = list(
        db.scalars(
            select(Alert)
            .where(
                (Alert.source_ip == canonical_ip)
                | Alert.id.in_(
                    select(AlertEvidence.alert_id)
                    .join(Event, AlertEvidence.event_id == Event.id)
                    .where(Event.source_ip == canonical_ip)
                )
            )
            .order_by(Alert.detection_timestamp.desc())
        ).all()
    )

    # Observed behavior summary (strictly factual, never claims malicious without evidence)
    if total_events == 0:
        observed_summary = "No events observed for this IP address in the database."
    elif alerts:
        observed_summary = (
            f"Observed {total_events} event(s) ({failed_count} failed, {success_count} succeeded) "
            f"linked to {len(alerts)} detection alert(s) requiring investigation."
        )
    else:
        observed_summary = (
            f"Observed {total_events} event(s) ({failed_count} failed, {success_count} succeeded) "
            "with no triggered detection alerts."
        )

    reputation = _lookup_optional_reputation(canonical_ip, ip_meta, check_reputation)

    return {
        "ip_info": ip_meta,
        "observed_behavior": {
            "total_events": total_events,
            "failed_events": failed_count,
            "success_events": success_count,
            "first_seen": events[0].timestamp.isoformat() if events else None,
            "last_seen": events[-1].timestamp.isoformat() if events else None,
            "summary": observed_summary,
        },
        "external_reputation": reputation,
        "targeted_usernames": targeted_usernames,
        "activity_timeline": list(timeline_buckets.values()),
        "associated_alerts": [
            {
                "id": a.id,
                "alert_uid": a.alert_uid,
                "rule_name": a.rule_name,
                "severity": a.severity,
                "status": a.status,
                "event_count": a.event_count,
                "first_seen": a.first_seen.isoformat(),
                "last_seen": a.last_seen.isoformat(),
            }
            for a in alerts
        ],
    }


def _lookup_optional_reputation(ip_str: str, ip_meta: dict[str, Any], check_reputation: bool) -> dict[str, Any]:
    if ip_meta["is_private"] or ip_meta["is_loopback"] or ip_meta["is_reserved"]:
        return {
            "status": "Not applicable (non-public IP)",
            "provider": None,
            "details": f"Classified locally via Python ipaddress as {ip_meta['classification']}.",
        }

    api_key = get_settings().abuseipdb_api_key.strip()
    if not check_reputation or not api_key:
        return {
            "status": "Not checked",
            "provider": "AbuseIPDB" if api_key else None,
            "details": (
                "Optional external reputation lookup not requested."
                if api_key
                else "External reputation API key not configured. Operating in offline mode."
            ),
        }

    try:
        resp = httpx.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip_str, "maxAgeInDays": "90"},
            timeout=5.0,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "status": "Checked",
                "provider": "AbuseIPDB",
                "abuse_confidence_score": data.get("abuseConfidenceScore"),
                "country_code": data.get("countryCode"),
                "isp": data.get("isp"),
                "total_reports": data.get("totalReports"),
            }
        return {
            "status": "Not checked",
            "provider": "AbuseIPDB",
            "details": f"External API returned HTTP {resp.status_code}.",
        }
    except Exception as exc:
        return {
            "status": "Not checked",
            "provider": "AbuseIPDB",
            "details": f"External API unreachable: {exc}",
        }
