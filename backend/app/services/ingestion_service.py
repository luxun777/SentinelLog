from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import sanitize_filename, validate_upload_extension
from app.database.session import utc_now
from app.detection.engine import DetectionEngine
from app.models.models import AuditLog, Event, IngestionJob, LogSource, ParsingError, RawLog
from app.parsers.base import ParseResult
from app.parsers.factory import SUPPORTED_SOURCE_TYPES, detect_source_type, get_parser

BATCH_SIZE = 500


def compute_event_hash(source_type: str, timestamp_iso: str, raw_content: str) -> str:
    payload = f"{source_type}|{timestamp_iso}|{raw_content}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


def compute_content_hash(raw_content: str) -> str:
    return hashlib.sha256(raw_content.encode("utf-8", errors="replace")).hexdigest()


def _persist_parse_results(
    db: Session,
    results_iter,
    resolved_source_type: str,
    job: IngestionJob,
    log_source_id: int | None,
) -> list[int]:
    new_event_ids: list[int] = []
    batch_candidates: list[tuple[ParseResult, str]] = []

    def _flush_batch() -> None:
        if not batch_candidates:
            return
        hashes = [item[1] for item in batch_candidates]
        existing_hashes = set(
            db.scalars(select(Event.event_hash).where(Event.event_hash.in_(hashes))).all()
        )
        seen_in_batch: set[str] = set()

        for res, ev_hash in batch_candidates:
            if ev_hash in existing_hashes or ev_hash in seen_in_batch:
                job.duplicate_events += 1
                continue
            seen_in_batch.add(ev_hash)
            parsed = res.event
            assert parsed is not None

            raw_row = RawLog(
                ingestion_job_id=job.id,
                log_source_id=log_source_id,
                line_number=res.line_number,
                raw_content=res.raw_line,
                content_hash=compute_content_hash(res.raw_line),
            )
            db.add(raw_row)
            db.flush()

            ev_row = Event(
                event_hash=ev_hash,
                timestamp=parsed.timestamp,
                source_ip=parsed.source_ip,
                destination_ip=parsed.destination_ip,
                username=parsed.username,
                hostname=parsed.hostname,
                event_category=parsed.event_category,
                event_action=parsed.event_action,
                event_outcome=parsed.event_outcome,
                source_type=parsed.source_type,
                protocol=parsed.protocol,
                http_method=parsed.http_method,
                requested_url=parsed.requested_url,
                http_status=parsed.http_status,
                windows_event_id=parsed.windows_event_id,
                parser_status=parsed.parser_status,
                extra_data=json.dumps(parsed.extra_data, ensure_ascii=False) if parsed.extra_data else None,
                raw_log_id=raw_row.id,
                ingestion_job_id=job.id,
                log_source_id=log_source_id,
            )
            db.add(ev_row)
            db.flush()
            new_event_ids.append(ev_row.id)
            job.parsed_events += 1

        db.commit()
        batch_candidates.clear()

    for res in results_iter:
        job.total_lines += 1
        if not res.ok or res.event is None:
            job.failed_lines += 1
            db.add(
                ParsingError(
                    ingestion_job_id=job.id,
                    line_number=res.line_number,
                    raw_line=res.raw_line[:4000],
                    error_reason=res.error_reason or "Unknown parsing error",
                    source_type=resolved_source_type,
                )
            )
            continue

        ev_hash = compute_event_hash(
            res.event.source_type,
            res.event.timestamp.isoformat(),
            res.raw_line,
        )
        batch_candidates.append((res, ev_hash))
        if len(batch_candidates) >= BATCH_SIZE:
            _flush_batch()

    _flush_batch()
    return new_event_ids


def ingest_file(
    db: Session,
    file_path: Path,
    original_filename: str,
    source_type: str = "auto",
    log_source_id: int | None = None,
    on_progress: Callable[[dict], None] | None = None,
) -> IngestionJob:
    if source_type != "auto" and source_type not in SUPPORTED_SOURCE_TYPES:
        raise ValueError(f"Unsupported source_type '{source_type}'.")

    resolved_type = detect_source_type(file_path, original_filename) if source_type == "auto" else source_type
    file_size = file_path.stat().st_size

    if log_source_id is None:
        source = LogSource(
            name=sanitize_filename(original_filename),
            source_type=resolved_type,
            file_path=None,
            is_monitored=False,
            status="uploaded",
        )
        db.add(source)
        db.flush()
        log_source_id = source.id

    job = IngestionJob(
        log_source_id=log_source_id,
        filename=sanitize_filename(original_filename),
        stored_path=str(file_path),
        file_size_bytes=file_size,
        source_type=resolved_type,
        status="processing",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    try:
        parser = get_parser(resolved_type)
        new_event_ids = _persist_parse_results(
            db=db,
            results_iter=parser.iter_file(file_path),
            resolved_source_type=resolved_type,
            job=job,
            log_source_id=log_source_id,
        )

        engine = DetectionEngine()
        alerts = engine.evaluate_events(db, new_event_ids) if new_event_ids else []
        job.alerts_generated = len(alerts)
        job.status = "completed_with_errors" if job.failed_lines > 0 else "completed"
        job.completed_at = utc_now()

        db.add(
            AuditLog(
                action="ingestion_completed",
                entity_type="ingestion_job",
                entity_id=str(job.id),
                actor="IngestionEngine",
                details=(
                    f"File '{job.filename}' ({resolved_type}): {job.parsed_events} parsed, "
                    f"{job.duplicate_events} duplicates, {job.failed_lines} failed, {job.alerts_generated} alerts."
                ),
            )
        )
        db.commit()
        db.refresh(job)
        if on_progress:
            on_progress({"job_id": job.id, "status": job.status, "parsed_events": job.parsed_events})
        return job
    except Exception as exc:
        db.rollback()
        job.status = "failed"
        job.error_message = str(exc)
        job.completed_at = utc_now()
        db.add(job)
        db.commit()
        db.refresh(job)
        raise


def reprocess_ingestion_job(db: Session, job_id: int) -> IngestionJob:
    job = db.get(IngestionJob, job_id)
    if not job:
        raise ValueError(f"Ingestion job {job_id} not found.")
    if not job.stored_path:
        raise ValueError("Original uploaded file path is not recorded for this job.")
    path = Path(job.stored_path)
    if not path.exists():
        raise ValueError("Original uploaded file is no longer available on disk.")

    # Clear old parsing errors for a clean reprocess record while keeping existing non-duplicate events
    for err in list(job.parsing_errors):
        db.delete(err)
    job.total_lines = 0
    job.parsed_events = 0
    job.failed_lines = 0
    job.duplicate_events = 0
    job.alerts_generated = 0
    job.status = "processing"
    job.error_message = None
    db.commit()

    parser = get_parser(job.source_type)
    new_event_ids = _persist_parse_results(
        db=db,
        results_iter=parser.iter_file(path),
        resolved_source_type=job.source_type,
        job=job,
        log_source_id=job.log_source_id,
    )
    alerts = DetectionEngine().evaluate_events(db, new_event_ids if new_event_ids else None)
    job.alerts_generated = len(alerts)
    job.status = "completed_with_errors" if job.failed_lines > 0 else "completed"
    job.completed_at = utc_now()
    db.commit()
    db.refresh(job)
    return job


def validate_and_save_upload(filename: str, content_stream) -> tuple[Path, int]:
    settings = get_settings()
    validate_upload_extension(filename)
    safe_name = sanitize_filename(filename)
    upload_dir = Path(settings.upload_dir).resolve()
    upload_dir.mkdir(parents=True, exist_ok=True)
    target_path = (upload_dir / f"{utc_now().strftime('%Y%m%d%H%M%S%f')}_{safe_name}").resolve()
    if target_path.parent != upload_dir:
        raise ValueError("Invalid upload destination path.")

    total_bytes = 0
    chunk_size = 64 * 1024
    with target_path.open("wb") as out:
        while True:
            chunk = content_stream.read(chunk_size)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > settings.max_upload_bytes:
                out.close()
                target_path.unlink(missing_ok=True)
                raise ValueError(
                    f"File '{safe_name}' exceeds maximum allowed upload size of {settings.max_upload_mb} MB."
                )
            out.write(chunk)

    if total_bytes == 0:
        target_path.unlink(missing_ok=True)
        raise ValueError(f"Uploaded file '{safe_name}' is empty.")

    return target_path, total_bytes
