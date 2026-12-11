from __future__ import annotations

import json
from pathlib import Path
from fastapi import APIRouter, Depends
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.models import AppSetting, AuditLog
from app.monitoring.live_monitor import get_effective_allowed_roots
from app.schemas.schemas import SettingsUpdateRequest

router = APIRouter(prefix="/api", tags=["Settings & Audit"])


@router.get("/settings")
def get_app_settings(db: Session = Depends(get_db)):
    settings = get_settings()
    tz_row = db.get(AppSetting, "local_timezone")
    dirs_row = db.get(AppSetting, "allowed_monitor_dirs")
    custom_dirs: list[str] = []
    if dirs_row and dirs_row.value:
        try:
            custom_dirs = json.loads(dirs_row.value)
        except json.JSONDecodeError:
            custom_dirs = []

    return {
        "local_timezone": tz_row.value if tz_row else settings.local_timezone,
        "allowed_monitor_dirs": custom_dirs,
        "effective_monitor_dirs": [str(p) for p in get_effective_allowed_roots(db)],
        "external_reputation_configured": bool(settings.abuseipdb_api_key.strip()),
        "max_upload_mb": settings.max_upload_mb,
    }


@router.patch("/settings")
def update_app_settings(payload: SettingsUpdateRequest, db: Session = Depends(get_db)):
    if payload.local_timezone is not None:
        row = db.get(AppSetting, "local_timezone")
        if row:
            row.value = payload.local_timezone.strip() or "UTC"
        else:
            db.add(AppSetting(key="local_timezone", value=payload.local_timezone.strip() or "UTC"))

    if payload.allowed_monitor_dirs is not None:
        cleaned = []
        for raw in payload.allowed_monitor_dirs:
            val = raw.strip()
            if val:
                cleaned.append(str(Path(val).expanduser().resolve()))
        row = db.get(AppSetting, "allowed_monitor_dirs")
        serialized = json.dumps(cleaned)
        if row:
            row.value = serialized
        else:
            db.add(AppSetting(key="allowed_monitor_dirs", value=serialized))

    db.add(
        AuditLog(
            action="settings_updated",
            entity_type="settings",
            entity_id="global",
            actor="SOC Analyst",
            details="Updated SentinelLog application preferences.",
        )
    )
    db.commit()
    return get_app_settings(db)


@router.get("/audit-logs")
def list_audit_logs(limit: int = 100, db: Session = Depends(get_db)):
    limit = max(1, min(limit, 500))
    rows = list(db.scalars(select(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit)).all())
    return [
        {
            "id": r.id,
            "action": r.action,
            "entity_type": r.entity_type,
            "entity_id": r.entity_id,
            "actor": r.actor,
            "details": r.details,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
