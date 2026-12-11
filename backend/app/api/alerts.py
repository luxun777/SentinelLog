from __future__ import annotations

import json
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.database.session import get_db
from app.models.models import Alert, AlertEvidence, AuditLog, Event, InvestigationNote
from app.schemas.schemas import (
    AlertDetailOut,
    AlertListResponse,
    AlertOut,
    AlertUpdate,
    EventOut,
    InvestigationNoteCreate,
    InvestigationNoteOut,
)

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


def _to_alert_out(alert: Alert) -> AlertOut:
    return AlertOut(
        id=alert.id,
        alert_uid=alert.alert_uid,
        detection_rule_id=alert.detection_rule_id,
        rule_key=alert.rule.rule_key if alert.rule else None,
        rule_name=alert.rule_name,
        severity=alert.severity,
        source_ip=alert.source_ip,
        affected_username=alert.affected_username,
        event_count=alert.event_count,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        description=alert.description,
        detection_timestamp=alert.detection_timestamp,
        status=alert.status,
        evidence_event_ids=[link.event_id for link in alert.evidence_links],
    )


def _to_event_out(ev: Event) -> EventOut:
    extra = {}
    if ev.extra_data:
        try:
            extra = json.loads(ev.extra_data)
        except json.JSONDecodeError:
            extra = {}
    return EventOut(
        id=ev.id,
        event_uid=ev.event_uid,
        timestamp=ev.timestamp,
        source_ip=ev.source_ip,
        destination_ip=ev.destination_ip,
        username=ev.username,
        hostname=ev.hostname,
        event_category=ev.event_category,
        event_action=ev.event_action,
        event_outcome=ev.event_outcome,
        source_type=ev.source_type,
        protocol=ev.protocol,
        http_method=ev.http_method,
        requested_url=ev.requested_url,
        http_status=ev.http_status,
        windows_event_id=ev.windows_event_id,
        parser_status=ev.parser_status,
        raw_log=ev.raw_log.raw_content if ev.raw_log else None,
        extra_data=extra,
        associated_alert_ids=[link.alert_id for link in ev.alert_links],
    )


@router.get("", response_model=AlertListResponse)
def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    severity: str | None = None,
    rule: str | None = None,
    status_filter: str | None = Query(None, alias="status"),
    search: str | None = None,
    db: Session = Depends(get_db),
):
    stmt = select(Alert).options(joinedload(Alert.rule), joinedload(Alert.evidence_links))
    count_stmt = select(func.count()).select_from(Alert)

    conditions = []
    if severity:
        conditions.append(Alert.severity == severity)
    if rule:
        conditions.append(Alert.rule_name.ilike(f"%{rule.strip()}%"))
    if status_filter:
        conditions.append(Alert.status == status_filter)
    if search:
        term = f"%{search.strip()}%"
        conditions.append(
            or_(
                Alert.source_ip.ilike(term),
                Alert.affected_username.ilike(term),
                Alert.description.ilike(term),
            )
        )

    for cond in conditions:
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.scalar(count_stmt) or 0
    alerts = list(
        db.scalars(
            stmt.order_by(desc(Alert.detection_timestamp), desc(Alert.id))
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .unique()
        .all()
    )
    return AlertListResponse(
        items=[_to_alert_out(a) for a in alerts],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{alert_id}", response_model=AlertDetailOut)
def get_alert_detail(alert_id: int, db: Session = Depends(get_db)):
    alert = db.scalar(
        select(Alert)
        .options(
            joinedload(Alert.rule),
            joinedload(Alert.evidence_links).joinedload(AlertEvidence.event).joinedload(Event.raw_log),
            joinedload(Alert.evidence_links).joinedload(AlertEvidence.event).joinedload(Event.alert_links),
            joinedload(Alert.notes),
        )
        .where(Alert.id == alert_id)
    )
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")

    evidence_events = sorted(
        [link.event for link in alert.evidence_links if link.event is not None],
        key=lambda e: e.timestamp,
    )
    notes = sorted(alert.notes, key=lambda n: n.created_at, reverse=True)

    base = _to_alert_out(alert)
    return AlertDetailOut(
        **base.model_dump(),
        rule_description=alert.rule.description if alert.rule else None,
        evidence_events=[_to_event_out(e) for e in evidence_events],
        notes=[InvestigationNoteOut.model_validate(n) for n in notes],
    )


@router.get("/{alert_id}/correlation")
def get_alert_correlation(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")

    filters = []
    if alert.source_ip and "," not in alert.source_ip:
        filters.append(Event.source_ip == alert.source_ip)
    if alert.affected_username and "accounts" not in alert.affected_username and "," not in alert.affected_username:
        filters.append(Event.username == alert.affected_username)

    if not filters:
        return {"by_source_ip": {}, "by_username": {}, "related_events": []}

    related = list(
        db.scalars(
            select(Event)
            .options(joinedload(Event.raw_log), joinedload(Event.alert_links))
            .where(or_(*filters))
            .order_by(Event.timestamp.asc())
            .limit(200)
        )
        .unique()
        .all()
    )

    by_ip: dict[str, int] = {}
    by_user: dict[str, int] = {}
    for ev in related:
        if ev.source_ip:
            by_ip[ev.source_ip] = by_ip.get(ev.source_ip, 0) + 1
        if ev.username:
            by_user[ev.username] = by_user.get(ev.username, 0) + 1

    return {
        "by_source_ip": by_ip,
        "by_username": by_user,
        "related_events": [_to_event_out(e).model_dump(mode="json") for e in related],
    }


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(alert_id: int, payload: AlertUpdate, db: Session = Depends(get_db)):
    alert = db.scalar(
        select(Alert).options(joinedload(Alert.rule), joinedload(Alert.evidence_links)).where(Alert.id == alert_id)
    )
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")

    changes: list[str] = []
    if payload.status and payload.status != alert.status:
        changes.append(f"status: {alert.status} -> {payload.status}")
        alert.status = payload.status
    if payload.severity and payload.severity != alert.severity:
        changes.append(f"severity: {alert.severity} -> {payload.severity}")
        alert.severity = payload.severity

    if changes:
        db.add(
            AuditLog(
                action="alert_updated",
                entity_type="alert",
                entity_id=str(alert.id),
                actor="SOC Analyst",
                details="; ".join(changes),
            )
        )
        db.commit()
        db.refresh(alert)

    return _to_alert_out(alert)


@router.post("/{alert_id}/notes", response_model=InvestigationNoteOut, status_code=status.HTTP_201_CREATED)
def add_investigation_note(alert_id: int, payload: InvestigationNoteCreate, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")

    note = InvestigationNote(
        alert_id=alert_id,
        author=payload.author.strip(),
        note=payload.note.strip(),
    )
    db.add(note)
    db.flush()
    db.add(
        AuditLog(
            action="investigation_note_added",
            entity_type="alert",
            entity_id=str(alert_id),
            actor=note.author,
            details=f"Added investigation note #{note.id}",
        )
    )
    db.commit()
    db.refresh(note)
    return note
