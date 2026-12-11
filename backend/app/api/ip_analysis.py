from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import Event
from app.services.analytics_service import get_ip_analysis, get_top_ips, get_top_users

router = APIRouter(prefix="/api/ip", tags=["IP Analysis"])


@router.get("")
def list_observed_ips(limit: int = Query(25, ge=1, le=100), db: Session = Depends(get_db)):
    unique_ip_count = (
        db.scalar(select(func.count(func.distinct(Event.source_ip))).where(Event.source_ip.isnot(None))) or 0
    )
    ips = get_top_ips(db=db, limit=limit)
    targeted_users = get_top_users(db=db, limit=10)
    return {
        "unique_source_ip_count": unique_ip_count,
        "ips": ips,
        "most_targeted_usernames": targeted_users,
    }


@router.get("/{ip_address:path}")
def inspect_ip(
    ip_address: str,
    check_reputation: bool = False,
    db: Session = Depends(get_db),
):
    try:
        return get_ip_analysis(db=db, ip_address=ip_address, check_reputation=check_reputation)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
