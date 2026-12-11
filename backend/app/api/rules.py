from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.detection.engine import DetectionEngine, seed_default_rules
from app.models.models import AuditLog, DetectionRule
from app.schemas.schemas import DetectionRuleCreate, DetectionRuleOut, DetectionRuleUpdate

router = APIRouter(prefix="/api/rules", tags=["Detection Rules"])

NON_NULLABLE_RULE_FIELDS = {"name", "description", "severity", "enabled", "threshold", "window_minutes"}


@router.get("", response_model=list[DetectionRuleOut])
def list_rules(db: Session = Depends(get_db)):
    seed_default_rules(db)
    return list(db.scalars(select(DetectionRule).order_by(DetectionRule.id.asc())).all())


@router.post("", response_model=DetectionRuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(payload: DetectionRuleCreate, db: Session = Depends(get_db)):
    existing = db.scalar(select(DetectionRule).where(DetectionRule.rule_key == payload.rule_key))
    if existing:
        raise HTTPException(status_code=409, detail=f"Rule with key '{payload.rule_key}' already exists.")
    rule = DetectionRule(**payload.model_dump())
    db.add(rule)
    db.flush()
    db.add(
        AuditLog(
            action="rule_created",
            entity_type="detection_rule",
            entity_id=str(rule.id),
            actor="SOC Analyst",
            details=f"Created rule '{rule.rule_key}'.",
        )
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.patch("/{rule_id}", response_model=DetectionRuleOut)
def update_rule(rule_id: int, payload: DetectionRuleUpdate, db: Session = Depends(get_db)):
    rule = db.get(DetectionRule, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Detection rule {rule_id} not found.")

    update_data = payload.model_dump(exclude_unset=True)
    for key, val in update_data.items():
        if key in NON_NULLABLE_RULE_FIELDS and val is None:
            raise HTTPException(status_code=422, detail=f"Field '{key}' cannot be empty or null.")
        setattr(rule, key, val)

    db.add(
        AuditLog(
            action="rule_updated",
            entity_type="detection_rule",
            entity_id=str(rule.id),
            actor="SOC Analyst",
            details=f"Updated fields on rule '{rule.rule_key}': {', '.join(update_data.keys())}.",
        )
    )
    db.commit()
    db.refresh(rule)
    return rule


@router.post("/evaluate")
def evaluate_all_rules(db: Session = Depends(get_db)):
    alerts = DetectionEngine().evaluate_events(db, event_ids=None)
    return {"alerts_triggered_or_updated": len(alerts)}
