from __future__ import annotations

import io
from datetime import datetime
from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import AuditLog
from app.reports.report_generator import (
    build_report_data,
    render_report_csv,
    render_report_json,
    render_report_pdf,
)
from app.schemas.schemas import ReportGenerateRequest

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("")
def get_report_preview(
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    db: Session = Depends(get_db),
):
    return build_report_data(db, start_date=start_date, end_date=end_date)


@router.post("/generate")
def generate_report(payload: ReportGenerateRequest, db: Session = Depends(get_db)):
    report_data = build_report_data(db, start_date=payload.start_date, end_date=payload.end_date)

    db.add(
        AuditLog(
            action="report_generated",
            entity_type="report",
            entity_id=payload.format,
            actor="SOC Analyst",
            details=f"Generated {payload.format.upper()} report ({report_data['date_range']['start_date']} to {report_data['date_range']['end_date']}).",
        )
    )
    db.commit()

    if payload.format == "csv":
        content = render_report_csv(report_data)
        return StreamingResponse(
            io.BytesIO(content),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="sentinellog_report.csv"'},
        )
    if payload.format == "pdf":
        content = render_report_pdf(report_data)
        return StreamingResponse(
            io.BytesIO(content),
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="sentinellog_report.pdf"'},
        )

    content = render_report_json(report_data)
    return StreamingResponse(
        io.BytesIO(content),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="sentinellog_report.json"'},
    )
