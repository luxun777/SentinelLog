from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import IngestionJob, ParsingError
from app.monitoring.live_monitor import ws_manager
from app.parsers.factory import SUPPORTED_SOURCE_TYPES
from app.schemas.schemas import IngestionJobDetailOut, IngestionJobOut
from app.services.ingestion_service import ingest_file, reprocess_ingestion_job, validate_and_save_upload

router = APIRouter(prefix="/api/ingestion", tags=["Ingestion"])


@router.post("/upload", response_model=list[IngestionJobOut], status_code=status.HTTP_201_CREATED)
async def upload_log_files(
    files: list[UploadFile] = File(...),
    source_type: str = Form("auto"),
    db: Session = Depends(get_db),
):
    if not files:
        raise HTTPException(status_code=400, detail="At least one log file must be uploaded.")
    if source_type != "auto" and source_type not in SUPPORTED_SOURCE_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported source_type '{source_type}'. Must be 'auto' or one of {sorted(SUPPORTED_SOURCE_TYPES)}.",
        )

    jobs: list[IngestionJob] = []
    for upload in files:
        filename = upload.filename or "uploaded.log"
        try:
            saved_path, _ = validate_and_save_upload(filename, upload.file)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            await upload.close()

        try:
            job = ingest_file(
                db=db,
                file_path=saved_path,
                original_filename=filename,
                source_type=source_type,
            )
            jobs.append(job)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    await ws_manager.broadcast(
        {
            "type": "ingestion_completed",
            "jobs": [
                {
                    "id": j.id,
                    "filename": j.filename,
                    "parsed_events": j.parsed_events,
                    "failed_lines": j.failed_lines,
                    "alerts_generated": j.alerts_generated,
                }
                for j in jobs
            ],
        }
    )
    return jobs


@router.get("/jobs", response_model=list[IngestionJobOut])
def list_ingestion_jobs(limit: int = 50, db: Session = Depends(get_db)):
    limit = max(1, min(limit, 200))
    return list(db.scalars(select(IngestionJob).order_by(desc(IngestionJob.started_at)).limit(limit)).all())


@router.get("/jobs/{job_id}", response_model=IngestionJobDetailOut)
def get_ingestion_job(job_id: int, db: Session = Depends(get_db)):
    job = db.get(IngestionJob, job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Ingestion job {job_id} not found.")
    errors = list(
        db.scalars(
            select(ParsingError)
            .where(ParsingError.ingestion_job_id == job_id)
            .order_by(ParsingError.line_number.asc())
            .limit(500)
        ).all()
    )
    return IngestionJobDetailOut(
        **{
            "id": job.id,
            "job_uid": job.job_uid,
            "log_source_id": job.log_source_id,
            "filename": job.filename,
            "file_size_bytes": job.file_size_bytes,
            "source_type": job.source_type,
            "status": job.status,
            "total_lines": job.total_lines,
            "parsed_events": job.parsed_events,
            "failed_lines": job.failed_lines,
            "duplicate_events": job.duplicate_events,
            "alerts_generated": job.alerts_generated,
            "error_message": job.error_message,
            "started_at": job.started_at,
            "completed_at": job.completed_at,
            "parsing_errors": errors,
        }
    )


@router.post("/jobs/{job_id}/reprocess", response_model=IngestionJobOut)
async def reprocess_job(job_id: int, db: Session = Depends(get_db)):
    try:
        job = reprocess_ingestion_job(db, job_id)
    except ValueError as exc:
        raise HTTPException(status_code=404 if "not found" in str(exc).lower() else 400, detail=str(exc)) from exc

    await ws_manager.broadcast({"type": "ingestion_reprocessed", "job_id": job.id})
    return job
