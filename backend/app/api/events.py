from __future__ import annotations

import csv
import io
import json
import math
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import Select, asc, desc, func, select
from sqlalchemy.orm import Session, joinedload

from app.database.session import get_db
from app.models.models import AlertEvidence, Event
from app.schemas.schemas import EventListResponse, EventOut

router = APIRouter(prefix="/api/events", tags=["Events"])


def _serialize_event(ev: Event, include_raw: bool = True) -> EventOut:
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
        raw_log=ev.raw_log.raw_content if include_raw and ev.raw_log else None,
        extra_data=extra,
        associated_alert_ids=[link.alert_id for link in ev.alert_links],
    )


def _apply_filters(
    stmt: Select,
    source_ip: str | None,
    username: str | None,
    category: str | None,
    outcome: str | None,
    source_type: str | None,
    search: str | None,
    start_date: datetime | None,
    end_date: datetime | None,
) -> Select:
    if source_ip:
        stmt = stmt.where(Event.source_ip.ilike(f"%{source_ip.strip()}%"))
    if username:
        stmt = stmt.where(Event.username.ilike(f"%{username.strip()}%"))
    if category:
        stmt = stmt.where(Event.event_category == category.strip())
    if outcome:
        stmt = stmt.where(Event.event_outcome == outcome.strip())
    if source_type:
        stmt = stmt.where(Event.source_type == source_type.strip())
    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(
            (Event.source_ip.ilike(term))
            | (Event.username.ilike(term))
            | (Event.event_action.ilike(term))
            | (Event.requested_url.ilike(term))
            | (Event.hostname.ilike(term))
        )
    if start_date:
        s = start_date.astimezone(timezone.utc) if start_date.tzinfo else start_date.replace(tzinfo=timezone.utc)
        stmt = stmt.where(Event.timestamp >= s)
    if end_date:
        e = end_date.astimezone(timezone.utc) if end_date.tzinfo else end_date.replace(tzinfo=timezone.utc)
        stmt = stmt.where(Event.timestamp <= e)
    return stmt


@router.get("", response_model=EventListResponse)
def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    source_ip: str | None = None,
    username: str | None = None,
    category: str | None = None,
    outcome: str | None = None,
    source_type: str | None = None,
    search: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    sort_order: Literal["asc", "desc"] = "desc",
    db: Session = Depends(get_db),
):
    count_stmt = _apply_filters(
        select(func.count()).select_from(Event),
        source_ip,
        username,
        category,
        outcome,
        source_type,
        search,
        start_date,
        end_date,
    )
    total = db.scalar(count_stmt) or 0

    order_col = desc(Event.timestamp) if sort_order == "desc" else asc(Event.timestamp)
    stmt = _apply_filters(
        select(Event).options(joinedload(Event.raw_log), joinedload(Event.alert_links)),
        source_ip,
        username,
        category,
        outcome,
        source_type,
        search,
        start_date,
        end_date,
    )
    stmt = stmt.order_by(order_col, desc(Event.id)).offset((page - 1) * page_size).limit(page_size)
    events = list(db.scalars(stmt).unique().all())

    return EventListResponse(
        items=[_serialize_event(ev) for ev in events],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max(1, math.ceil(total / page_size)) if total else 1,
    )


@router.get("/export")
def export_events(
    format: Literal["csv", "json"] = "csv",
    source_ip: str | None = None,
    username: str | None = None,
    category: str | None = None,
    outcome: str | None = None,
    source_type: str | None = None,
    search: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    db: Session = Depends(get_db),
):
    stmt = _apply_filters(
        select(Event).options(joinedload(Event.raw_log), joinedload(Event.alert_links)),
        source_ip,
        username,
        category,
        outcome,
        source_type,
        search,
        start_date,
        end_date,
    ).order_by(desc(Event.timestamp)).limit(5000)
    events = list(db.scalars(stmt).unique().all())
    serialized = [_serialize_event(ev) for ev in events]

    if format == "json":
        payload = json.dumps([item.model_dump(mode="json") for item in serialized], indent=2).encode("utf-8")
        return StreamingResponse(
            io.BytesIO(payload),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="sentinellog_events.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id",
        "event_uid",
        "timestamp",
        "source_type",
        "event_category",
        "event_action",
        "event_outcome",
        "source_ip",
        "username",
        "hostname",
        "http_method",
        "requested_url",
        "http_status",
        "windows_event_id",
        "raw_log",
    ])
    for ev in serialized:
        writer.writerow([
            ev.id,
            ev.event_uid,
            ev.timestamp.isoformat(),
            ev.source_type,
            ev.event_category,
            ev.event_action,
            ev.event_outcome,
            ev.source_ip or "",
            ev.username or "",
            ev.hostname or "",
            ev.http_method or "",
            ev.requested_url or "",
            ev.http_status or "",
            ev.windows_event_id or "",
            ev.raw_log or "",
        ])

    return StreamingResponse(
        io.BytesIO(buf.getvalue().encode("utf-8")),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinellog_events.csv"'},
    )


@router.get("/{event_id}", response_model=EventOut)
def get_event_detail(event_id: int, db: Session = Depends(get_db)):
    ev = db.scalar(
        select(Event)
        .options(joinedload(Event.raw_log), joinedload(Event.alert_links))
        .where(Event.id == event_id)
    )
    if not ev:
        raise HTTPException(status_code=404, detail=f"Event {event_id} not found.")
    return _serialize_event(ev)
