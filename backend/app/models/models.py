from __future__ import annotations

import uuid
from datetime import datetime
from sqlalchemy import (
    Boolean,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base, UTCDateTime, utc_now


class LogSource(Base):
    __tablename__ = "log_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    file_path: Mapped[str | None] = mapped_column(Text, nullable=True, unique=True)
    is_monitored: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    last_offset: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_inode: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_line_number: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="uploaded", nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False)

    ingestion_jobs: Mapped[list[IngestionJob]] = relationship(back_populates="log_source")
    events: Mapped[list[Event]] = relationship(back_populates="log_source")


class IngestionJob(Base):
    __tablename__ = "ingestion_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_uid: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid.uuid4()), unique=True, nullable=False)
    log_source_id: Mapped[int | None] = mapped_column(ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False, index=True)
    total_lines: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    parsed_events: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_lines: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_events: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    alerts_generated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    log_source: Mapped[LogSource | None] = relationship(back_populates="ingestion_jobs")
    parsing_errors: Mapped[list[ParsingError]] = relationship(back_populates="ingestion_job", cascade="all, delete-orphan")
    events: Mapped[list[Event]] = relationship(back_populates="ingestion_job")


class RawLog(Base):
    __tablename__ = "raw_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ingestion_job_id: Mapped[int | None] = mapped_column(ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), nullable=True, index=True)
    log_source_id: Mapped[int | None] = mapped_column(ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True)
    line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_content: Mapped[str] = mapped_column(Text, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    event: Mapped[Event | None] = relationship(back_populates="raw_log", uselist=False)


class Event(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid.uuid4()), unique=True, nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    username: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    event_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    event_outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    http_method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    requested_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    windows_event_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    parser_status: Mapped[str] = mapped_column(String(32), default="parsed", nullable=False)
    extra_data: Mapped[str | None] = mapped_column(Text, nullable=True)

    raw_log_id: Mapped[int] = mapped_column(ForeignKey("raw_logs.id", ondelete="RESTRICT"), nullable=False, unique=True)
    ingestion_job_id: Mapped[int | None] = mapped_column(ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), nullable=True, index=True)
    log_source_id: Mapped[int | None] = mapped_column(ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    raw_log: Mapped[RawLog] = relationship(back_populates="event")
    ingestion_job: Mapped[IngestionJob | None] = relationship(back_populates="events")
    log_source: Mapped[LogSource | None] = relationship(back_populates="events")
    alert_links: Mapped[list[AlertEvidence]] = relationship(back_populates="event")

    __table_args__ = (
        Index("ix_events_ts_outcome", "timestamp", "event_outcome"),
        Index("ix_events_ip_ts", "source_ip", "timestamp"),
        Index("ix_events_user_ts", "username", "timestamp"),
    )


class ParsingError(Base):
    __tablename__ = "parsing_errors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ingestion_job_id: Mapped[int] = mapped_column(ForeignKey("ingestion_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_line: Mapped[str] = mapped_column(Text, nullable=False)
    error_reason: Mapped[str] = mapped_column(Text, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    ingestion_job: Mapped[IngestionJob] = relationship(back_populates="parsing_errors")


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    threshold: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    window_minutes: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    distinct_target_threshold: Mapped[int | None] = mapped_column(Integer, nullable=True)
    config_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False)

    alerts: Mapped[list[Alert]] = relationship(back_populates="rule")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid.uuid4()), unique=True, nullable=False)
    detection_rule_id: Mapped[int] = mapped_column(ForeignKey("detection_rules.id", ondelete="RESTRICT"), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    affected_username: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    detection_timestamp: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="New", nullable=False, index=True)

    rule: Mapped[DetectionRule] = relationship(back_populates="alerts")
    evidence_links: Mapped[list[AlertEvidence]] = relationship(back_populates="alert", cascade="all, delete-orphan")
    notes: Mapped[list[InvestigationNote]] = relationship(back_populates="alert", cascade="all, delete-orphan")


class AlertEvidence(Base):
    __tablename__ = "alert_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("events.id", ondelete="RESTRICT"), nullable=False, index=True)

    alert: Mapped[Alert] = relationship(back_populates="evidence_links")
    event: Mapped[Event] = relationship(back_populates="alert_links")

    __table_args__ = (UniqueConstraint("alert_id", "event_id", name="uq_alert_evidence"),)


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    author: Mapped[str] = mapped_column(String(128), default="SOC Analyst", nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    alert: Mapped[Alert] = relationship(back_populates="notes")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), default="SOC Analyst", nullable=False)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False, index=True)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False)
