from __future__ import annotations

from datetime import datetime
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.services.analytics_service import (
    get_hourly_analytics,
    get_overview_analytics,
    get_top_ips,
    get_top_users,
)

router = APIRouter(prefix="/api/analytics", tags=["Analytics"])


@router.get("/overview")
def analytics_overview(
    time_range: str | None = Query(None, alias="range"),
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    db: Session = Depends(get_db),
):
    return get_overview_analytics(
        db=db,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
    )


@router.get("/hourly")
def analytics_hourly(
    time_range: str | None = Query(None, alias="range"),
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    db: Session = Depends(get_db),
):
    return get_hourly_analytics(
        db=db,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
    )


@router.get("/top-ips")
def analytics_top_ips(
    time_range: str | None = Query(None, alias="range"),
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    limit: int = Query(10, ge=1, le=100),
    db: Session = Depends(get_db),
):
    return get_top_ips(
        db=db,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        limit=limit,
    )


@router.get("/top-users")
def analytics_top_users(
    time_range: str | None = Query(None, alias="range"),
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    limit: int = Query(10, ge=1, le=100),
    db: Session = Depends(get_db),
):
    return get_top_users(
        db=db,
        time_range=time_range,
        start_date=start_date,
        end_date=end_date,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        limit=limit,
    )
