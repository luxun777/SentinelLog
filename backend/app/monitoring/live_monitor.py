from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from fastapi import WebSocket
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import validate_monitor_path
from app.database.session import SessionLocal, utc_now
from app.detection.engine import DetectionEngine
from app.models.models import AppSetting, AuditLog, Event, IngestionJob, LogSource, ParsingError, RawLog
from app.parsers.factory import SUPPORTED_SOURCE_TYPES, detect_source_type, get_parser
from app.services.ingestion_service import compute_content_hash, compute_event_hash


class WebSocketManager:
    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.add(websocket)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(websocket)

    async def broadcast(self, message: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._connections)
        if not targets:
            return
        payload = json.dumps(message, default=str)
        dead: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    self._connections.discard(ws)


ws_manager = WebSocketManager()


def get_effective_allowed_roots(db: Session) -> list[Path]:
    roots = list(get_settings().allowed_monitor_paths)
    setting = db.get(AppSetting, "allowed_monitor_dirs")
    if setting and setting.value:
        try:
            extra = json.loads(setting.value)
            if isinstance(extra, list):
                for item in extra:
                    if isinstance(item, str) and item.strip():
                        roots.append(Path(item.strip()).expanduser().resolve())
        except json.JSONDecodeError:
            pass
    return roots


def _file_identity(path: Path) -> str:
    st = path.stat()
    first_line_hash = "empty"
    if st.st_size > 0:
        try:
            with path.open("rb") as fh:
                first_line = fh.readline(512)
                if first_line.endswith(b"\n"):
                    first_line_hash = hashlib.sha256(first_line).hexdigest()[:16]
                else:
                    first_line_hash = "partial"
        except OSError:
            first_line_hash = "err"
    return f"{getattr(st, 'st_ino', 0)}:{int(st.st_ctime_ns)}:{first_line_hash}"


class LiveLogMonitor:
    """Polls user-configured approved local log files safely, handling rotation and deduplication."""

    def __init__(self, poll_interval: float = 1.5) -> None:
        self.poll_interval = poll_interval
        self._task: asyncio.Task[None] | None = None
        self._running = False

    def ensure_loop_started(self) -> None:
        if self._task is None or self._task.done():
            self._running = True
            self._task = asyncio.create_task(self._run_loop())

    async def shutdown(self) -> None:
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None

    def start_source(self, db: Session, file_path: str, source_type: str = "auto", name: str | None = None) -> LogSource:
        if source_type != "auto" and source_type not in SUPPORTED_SOURCE_TYPES:
            raise ValueError(f"Unsupported source_type '{source_type}'.")

        allowed_roots = get_effective_allowed_roots(db)
        resolved = validate_monitor_path(file_path, allowed_roots)
        if not resolved.exists():
            raise ValueError(f"Log file '{resolved}' does not exist.")
        if not os.access(resolved, os.R_OK):
            raise ValueError(f"Log file '{resolved}' is not readable.")

        resolved_type = detect_source_type(resolved, resolved.name) if source_type == "auto" else source_type
        canonical = str(resolved)
        existing = db.scalar(select(LogSource).where(LogSource.file_path == canonical))
        if existing:
            existing.is_monitored = True
            existing.source_type = resolved_type
            existing.status = "active"
            existing.last_error = None
            if name:
                existing.name = name
            source = existing
        else:
            source = LogSource(
                name=name or resolved.name,
                source_type=resolved_type,
                file_path=canonical,
                is_monitored=True,
                last_offset=0,
                last_inode=_file_identity(resolved),
                last_line_number=0,
                status="active",
            )
            db.add(source)

        db.flush()
        db.add(
            AuditLog(
                action="monitoring_started",
                entity_type="log_source",
                entity_id=str(source.id),
                actor="SOC Analyst",
                details=f"Started monitoring '{canonical}' as {resolved_type}.",
            )
        )
        db.commit()
        db.refresh(source)
        return source

    def stop_source(self, db: Session, source_id: int) -> LogSource:
        source = db.get(LogSource, source_id)
        if not source:
            raise ValueError(f"Log source {source_id} not found.")
        source.is_monitored = False
        source.status = "stopped"
        db.add(
            AuditLog(
                action="monitoring_stopped",
                entity_type="log_source",
                entity_id=str(source.id),
                actor="SOC Analyst",
                details=f"Stopped monitoring '{source.file_path or source.name}'.",
            )
        )
        db.commit()
        db.refresh(source)
        return source

    async def poll_once(self) -> list[dict[str, Any]]:
        notifications: list[dict[str, Any]] = []
        db = SessionLocal()
        try:
            sources = list(db.scalars(select(LogSource).where(LogSource.is_monitored.is_(True))).all())
            for source in sources:
                notif = self._process_source_delta(db, source)
                if notif:
                    notifications.append(notif)
        finally:
            db.close()

        for msg in notifications:
            await ws_manager.broadcast(msg)
        return notifications

    def _process_source_delta(self, db: Session, source: LogSource) -> dict[str, Any] | None:
        if not source.file_path:
            return None
        path = Path(source.file_path)
        if not path.exists():
            source.status = "error"
            source.last_error = f"Monitored file not found: {path}"
            db.commit()
            return {
                "type": "monitoring_error",
                "source_id": source.id,
                "error": source.last_error,
            }

        try:
            st = path.stat()
            current_identity = _file_identity(path)
            # Detect log rotation or truncation
            if (
                (source.last_inode and source.last_inode != "partial" and not source.last_inode.endswith(":empty") and not source.last_inode.endswith(":partial") and current_identity != source.last_inode)
                or st.st_size < source.last_offset
            ):
                source.last_offset = 0
                source.last_line_number = 0
                source.last_inode = current_identity

            if st.st_size == source.last_offset and current_identity == source.last_inode:
                if source.status != "active":
                    source.status = "active"
                    source.last_error = None
                    db.commit()
                return None

            with path.open("rb") as handle:
                handle.seek(source.last_offset)
                raw_bytes = handle.read()
                new_offset = handle.tell()

            if not raw_bytes:
                return None

            parser = get_parser(source.source_type)
            is_structured_win = source.source_type == "windows_security" and (
                path.suffix.lower() == ".csv" or raw_bytes.lstrip().startswith(b"[")
            )

            parse_results = []
            if is_structured_win:
                start_ln = 2 if path.suffix.lower() == ".csv" and source.last_line_number == 0 else source.last_line_number + 1
                parse_results = list(parser.iter_file(path, start_line=start_ln))
                if not parse_results:
                    source.last_offset = new_offset
                    db.commit()
                    return None
                source.last_line_number = max(r.line_number for r in parse_results)
            else:
                # Only consume complete lines ending with '\n' to avoid parsing partial writes
                last_nl = raw_bytes.rfind(b"\n")
                if last_nl == -1:
                    return None
                complete_bytes = raw_bytes[: last_nl + 1]
                new_offset = source.last_offset + len(complete_bytes)
                text = complete_bytes.decode("utf-8", errors="replace")
                lines = text.splitlines()
                if not lines:
                    source.last_offset = new_offset
                    db.commit()
                    return None
                for raw_line in lines:
                    stripped = raw_line.rstrip("\r\n")
                    if not stripped.strip():
                        continue
                    source.last_line_number += 1
                    parse_results.append(parser.parse_line(stripped, line_number=source.last_line_number))

            job = IngestionJob(
                log_source_id=source.id,
                filename=f"[LIVE] {source.name}",
                stored_path=str(path),
                file_size_bytes=len(raw_bytes),
                source_type=source.source_type,
                status="processing",
            )
            db.add(job)
            db.flush()

            new_events: list[Event] = []
            for res in parse_results:
                stripped = res.raw_line.rstrip("\r\n")
                job.total_lines += 1
                if not res.ok or res.event is None:
                    job.failed_lines += 1
                    db.add(
                        ParsingError(
                            ingestion_job_id=job.id,
                            line_number=res.line_number,
                            raw_line=stripped[:4000],
                            error_reason=res.error_reason or "Unknown parsing error",
                            source_type=source.source_type,
                        )
                    )
                    continue

                ev_hash = compute_event_hash(
                    res.event.source_type,
                    res.event.timestamp.isoformat(),
                    stripped,
                )
                if db.scalar(select(Event.id).where(Event.event_hash == ev_hash)):
                    job.duplicate_events += 1
                    continue

                raw_row = RawLog(
                    ingestion_job_id=job.id,
                    log_source_id=source.id,
                    line_number=res.line_number,
                    raw_content=stripped,
                    content_hash=compute_content_hash(stripped),
                )
                db.add(raw_row)
                db.flush()

                ev_row = Event(
                    event_hash=ev_hash,
                    timestamp=res.event.timestamp,
                    source_ip=res.event.source_ip,
                    destination_ip=res.event.destination_ip,
                    username=res.event.username,
                    hostname=res.event.hostname,
                    event_category=res.event.event_category,
                    event_action=res.event.event_action,
                    event_outcome=res.event.event_outcome,
                    source_type=res.event.source_type,
                    protocol=res.event.protocol,
                    http_method=res.event.http_method,
                    requested_url=res.event.requested_url,
                    http_status=res.event.http_status,
                    windows_event_id=res.event.windows_event_id,
                    parser_status=res.event.parser_status,
                    extra_data=json.dumps(res.event.extra_data, ensure_ascii=False) if res.event.extra_data else None,
                    raw_log_id=raw_row.id,
                    ingestion_job_id=job.id,
                    log_source_id=source.id,
                )
                db.add(ev_row)
                db.flush()
                new_events.append(ev_row)
                job.parsed_events += 1

            new_alerts = DetectionEngine().evaluate_events(db, [e.id for e in new_events]) if new_events else []
            job.alerts_generated = len(new_alerts)
            job.status = "completed_with_errors" if job.failed_lines > 0 else "completed"
            job.completed_at = utc_now()

            source.last_offset = new_offset
            source.last_inode = current_identity
            source.status = "active"
            source.last_error = None
            db.commit()

            if new_events or new_alerts or job.failed_lines > 0:
                return {
                    "type": "live_update",
                    "source_id": source.id,
                    "source_name": source.name,
                    "new_events_count": len(new_events),
                    "new_alerts_count": len(new_alerts),
                    "failed_lines": job.failed_lines,
                    "events": [
                        {
                            "id": e.id,
                            "timestamp": e.timestamp.isoformat(),
                            "source_ip": e.source_ip,
                            "username": e.username,
                            "event_category": e.event_category,
                            "event_action": e.event_action,
                            "event_outcome": e.event_outcome,
                            "source_type": e.source_type,
                        }
                        for e in new_events[-10:]
                    ],
                    "alerts": [
                        {
                            "id": a.id,
                            "rule_name": a.rule_name,
                            "severity": a.severity,
                            "source_ip": a.source_ip,
                            "affected_username": a.affected_username,
                            "event_count": a.event_count,
                        }
                        for a in new_alerts
                    ],
                }
            return None
        except Exception as exc:
            db.rollback()
            source.status = "error"
            source.last_error = str(exc)
            db.add(source)
            db.commit()
            return {
                "type": "monitoring_error",
                "source_id": source.id,
                "error": str(exc),
            }

    async def _run_loop(self) -> None:
        while self._running:
            try:
                await self.poll_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            await asyncio.sleep(self.poll_interval)


live_monitor = LiveLogMonitor()
