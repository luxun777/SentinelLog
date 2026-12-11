from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.models import Alert, Event, InvestigationNote
from app.services.analytics_service import get_overview_analytics, get_top_ips, get_top_users


def build_report_data(
    db: Session,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
) -> dict[str, Any]:
    generated_at = datetime.now(timezone.utc)
    overview = get_overview_analytics(db, start_date=start_date, end_date=end_date)
    top_ips = get_top_ips(db, start_date=start_date, end_date=end_date, limit=10)
    top_users = get_top_users(db, start_date=start_date, end_date=end_date, limit=10)

    alert_stmt = select(Alert).order_by(Alert.detection_timestamp.desc())
    if start_date:
        s_utc = start_date.astimezone(timezone.utc) if start_date.tzinfo else start_date.replace(tzinfo=timezone.utc)
        alert_stmt = alert_stmt.where(Alert.last_seen >= s_utc)
    if end_date:
        e_utc = end_date.astimezone(timezone.utc) if end_date.tzinfo else end_date.replace(tzinfo=timezone.utc)
        alert_stmt = alert_stmt.where(Alert.first_seen <= e_utc)

    alerts = list(db.scalars(alert_stmt).all())
    notes_by_alert: dict[int, list[str]] = {}
    if alerts:
        notes = list(
            db.scalars(
                select(InvestigationNote).where(InvestigationNote.alert_id.in_([a.id for a in alerts]))
            ).all()
        )
        for note in notes:
            notes_by_alert.setdefault(note.alert_id, []).append(f"[{note.author}] {note.note}")

    event_stmt = select(func.count()).select_from(Event)
    if start_date:
        s_utc = start_date.astimezone(timezone.utc) if start_date.tzinfo else start_date.replace(tzinfo=timezone.utc)
        event_stmt = event_stmt.where(Event.timestamp >= s_utc)
    if end_date:
        e_utc = end_date.astimezone(timezone.utc) if end_date.tzinfo else end_date.replace(tzinfo=timezone.utc)
        event_stmt = event_stmt.where(Event.timestamp <= e_utc)

    total_events_in_range = db.scalar(event_stmt) or 0

    return {
        "generated_at": generated_at.isoformat(),
        "date_range": {
            "start_date": start_date.isoformat() if start_date else "All time",
            "end_date": end_date.isoformat() if end_date else "Present",
        },
        "summary": {
            **overview["metrics"],
            "total_events": total_events_in_range,
        },
        "authentication_statistics": overview["auth_success_vs_failure"],
        "severity_distribution": overview["alert_severity_distribution"],
        "event_type_distribution": overview["event_type_distribution"],
        "top_source_ips": top_ips,
        "targeted_usernames": top_users,
        "alerts": [
            {
                "id": a.id,
                "alert_uid": a.alert_uid,
                "rule_name": a.rule_name,
                "severity": a.severity,
                "status": a.status,
                "source_ip": a.source_ip,
                "affected_username": a.affected_username,
                "event_count": a.event_count,
                "first_seen": a.first_seen.isoformat(),
                "last_seen": a.last_seen.isoformat(),
                "description": a.description,
                "investigation_notes": notes_by_alert.get(a.id, []),
            }
            for a in alerts
        ],
    }


def render_report_json(report_data: dict[str, Any]) -> bytes:
    return json.dumps(report_data, indent=2, ensure_ascii=False).encode("utf-8")


def render_report_csv(report_data: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["SentinelLog Security Analysis Report"])
    writer.writerow(["Generated At (UTC)", report_data["generated_at"]])
    writer.writerow(["Start Date", report_data["date_range"]["start_date"]])
    writer.writerow(["End Date", report_data["date_range"]["end_date"]])
    writer.writerow([])

    writer.writerow(["Summary Metric", "Value"])
    for key, val in report_data["summary"].items():
        writer.writerow([key, val])
    writer.writerow([])

    writer.writerow(["Top Source IPs"])
    writer.writerow(["Source IP", "Classification", "Total Events", "Failed Events", "Distinct Users"])
    for item in report_data["top_source_ips"]:
        writer.writerow([
            item["source_ip"],
            item["classification"],
            item["total_events"],
            item["failed_events"],
            item["distinct_users"],
        ])
    writer.writerow([])

    writer.writerow(["Targeted Usernames"])
    writer.writerow(["Username", "Total Events", "Failed Logins", "Successful Logins", "Distinct IPs"])
    for item in report_data["targeted_usernames"]:
        writer.writerow([
            item["username"],
            item["total_events"],
            item["failed_logins"],
            item["successful_logins"],
            item["distinct_ips"],
        ])
    writer.writerow([])

    writer.writerow(["Detection Alerts & Investigation Summaries"])
    writer.writerow(["Alert ID", "Rule", "Severity", "Status", "Source IP", "Username", "Event Count", "First Seen", "Last Seen", "Notes"])
    for alert in report_data["alerts"]:
        writer.writerow([
            alert["id"],
            alert["rule_name"],
            alert["severity"],
            alert["status"],
            alert["source_ip"] or "",
            alert["affected_username"] or "",
            alert["event_count"],
            alert["first_seen"],
            alert["last_seen"],
            " | ".join(alert["investigation_notes"]),
        ])

    return buf.getvalue().encode("utf-8")


def render_report_pdf(report_data: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, title="SentinelLog Security Report")
    styles = getSampleStyleSheet()
    elements: list[Any] = []

    elements.append(Paragraph("SentinelLog — Security Analysis Report", styles["Title"]))
    elements.append(
        Paragraph(
            f"Generated (UTC): {report_data['generated_at']}<br/>"
            f"Date Range: {report_data['date_range']['start_date']} to {report_data['date_range']['end_date']}",
            styles["Normal"],
        )
    )
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Executive Summary", styles["Heading2"]))
    summary = report_data["summary"]
    summary_rows = [
        ["Metric", "Value"],
        ["Total Processed Events", str(summary["total_events"])],
        ["Successful Logins", str(summary["successful_logins"])],
        ["Failed Logins", str(summary["failed_logins"])],
        ["Unique Source IPs", str(summary["unique_source_ips"])],
        ["Active Alerts", str(summary["active_alerts"])],
        ["Critical Alerts", str(summary["critical_alerts"])],
    ]
    elements.append(_styled_table(summary_rows, [260, 220]))
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Top Source IPs", styles["Heading2"]))
    ip_rows = [["Source IP", "Class", "Total", "Failed", "Users"]]
    if report_data["top_source_ips"]:
        for ip_item in report_data["top_source_ips"][:10]:
            ip_rows.append([
                str(ip_item["source_ip"]),
                str(ip_item["classification"]),
                str(ip_item["total_events"]),
                str(ip_item["failed_events"]),
                str(ip_item["distinct_users"]),
            ])
    else:
        ip_rows.append(["No IP activity recorded", "-", "0", "0", "0"])
    elements.append(_styled_table(ip_rows, [150, 90, 80, 80, 80]))
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Targeted Usernames", styles["Heading2"]))
    user_rows = [["Username", "Total Events", "Failed", "Succeeded", "Distinct IPs"]]
    if report_data["targeted_usernames"]:
        for u in report_data["targeted_usernames"][:10]:
            user_rows.append([
                str(u["username"]),
                str(u["total_events"]),
                str(u["failed_logins"]),
                str(u["successful_logins"]),
                str(u["distinct_ips"]),
            ])
    else:
        user_rows.append(["No targeted usernames recorded", "0", "0", "0", "0"])
    elements.append(_styled_table(user_rows, [150, 85, 80, 85, 80]))
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Detection Alerts & Investigation Summaries", styles["Heading2"]))
    alert_rows = [["Rule", "Severity", "Status", "IP / User", "Events"]]
    if report_data["alerts"]:
        for a in report_data["alerts"][:25]:
            target = f"{a['source_ip'] or '-'} / {a['affected_username'] or '-'}"
            alert_rows.append([
                Paragraph(a["rule_name"], styles["Normal"]),
                a["severity"],
                a["status"],
                Paragraph(target, styles["Normal"]),
                str(a["event_count"]),
            ])
    else:
        alert_rows.append(["No alerts in selected date range", "-", "-", "-", "0"])
    elements.append(_styled_table(alert_rows, [160, 70, 85, 115, 50]))

    doc.build(elements)
    return buf.getvalue()


def _styled_table(data: list[list[Any]], col_widths: list[int]) -> Table:
    table = Table(data, colWidths=col_widths)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#22D3EE")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table
