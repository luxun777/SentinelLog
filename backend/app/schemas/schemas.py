from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field


AlertStatus = Literal["New", "Investigating", "Resolved", "False Positive"]
SeverityLevel = Literal["Critical", "High", "Medium", "Low"]


class ParsingErrorOut(BaseModel):
    id: int
    line_number: int
    raw_line: str
    error_reason: str
    source_type: str
    created_at: datetime

    model_config = {"from_attributes": True}


class IngestionJobOut(BaseModel):
    id: int
    job_uid: str
    log_source_id: int | None
    filename: str
    file_size_bytes: int
    source_type: str
    status: str
    total_lines: int
    parsed_events: int
    failed_lines: int
    duplicate_events: int
    alerts_generated: int
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None

    model_config = {"from_attributes": True}


class IngestionJobDetailOut(IngestionJobOut):
    parsing_errors: list[ParsingErrorOut] = Field(default_factory=list)


class EventOut(BaseModel):
    id: int
    event_uid: str
    timestamp: datetime
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    hostname: str | None
    event_category: str
    event_action: str
    event_outcome: str
    source_type: str
    protocol: str | None
    http_method: str | None
    requested_url: str | None
    http_status: int | None
    windows_event_id: int | None
    parser_status: str
    raw_log: str | None = None
    extra_data: dict[str, Any] = Field(default_factory=dict)
    associated_alert_ids: list[int] = Field(default_factory=list)


class EventListResponse(BaseModel):
    items: list[EventOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class InvestigationNoteCreate(BaseModel):
    author: str = Field(default="SOC Analyst", min_length=1, max_length=128)
    note: str = Field(..., min_length=1, max_length=4000)


class InvestigationNoteOut(BaseModel):
    id: int
    alert_id: int
    author: str
    note: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AlertOut(BaseModel):
    id: int
    alert_uid: str
    detection_rule_id: int
    rule_key: str | None = None
    rule_name: str
    severity: str
    source_ip: str | None
    affected_username: str | None
    event_count: int
    first_seen: datetime
    last_seen: datetime
    description: str
    detection_timestamp: datetime
    status: str
    evidence_event_ids: list[int] = Field(default_factory=list)


class AlertDetailOut(AlertOut):
    rule_description: str | None = None
    evidence_events: list[EventOut] = Field(default_factory=list)
    notes: list[InvestigationNoteOut] = Field(default_factory=list)


class AlertListResponse(BaseModel):
    items: list[AlertOut]
    total: int
    page: int
    page_size: int


class AlertUpdate(BaseModel):
    status: AlertStatus | None = None
    severity: SeverityLevel | None = None


class DetectionRuleOut(BaseModel):
    id: int
    rule_key: str
    name: str
    description: str
    severity: str
    enabled: bool
    threshold: int
    window_minutes: int
    distinct_target_threshold: int | None
    config_json: str | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class DetectionRuleCreate(BaseModel):
    rule_key: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-z0-9_]+$")
    name: str = Field(..., min_length=2, max_length=128)
    description: str = Field(..., min_length=4, max_length=2000)
    severity: SeverityLevel = "Medium"
    enabled: bool = True
    threshold: int = Field(default=5, ge=1, le=10000)
    window_minutes: int = Field(default=5, ge=1, le=1440)
    distinct_target_threshold: int | None = Field(default=None, ge=1, le=1000)
    config_json: str | None = None


class DetectionRuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=128)
    description: str | None = Field(default=None, min_length=4, max_length=2000)
    severity: SeverityLevel | None = None
    enabled: bool | None = None
    threshold: int | None = Field(default=None, ge=1, le=10000)
    window_minutes: int | None = Field(default=None, ge=1, le=1440)
    distinct_target_threshold: int | None = Field(default=None, ge=1, le=1000)
    config_json: str | None = None


class MonitorStartRequest(BaseModel):
    file_path: str = Field(..., min_length=1, max_length=1024)
    source_type: str = Field(default="auto")
    name: str | None = Field(default=None, max_length=128)


class MonitorStopRequest(BaseModel):
    source_id: int


class MonitoredSourceOut(BaseModel):
    id: int
    name: str
    source_type: str
    file_path: str | None
    is_monitored: bool
    last_offset: int
    last_line_number: int
    status: str
    last_error: str | None
    updated_at: datetime

    model_config = {"from_attributes": True}


class ReportGenerateRequest(BaseModel):
    start_date: datetime | None = None
    end_date: datetime | None = None
    format: Literal["json", "csv", "pdf"] = "json"


class SettingsUpdateRequest(BaseModel):
    local_timezone: str | None = None
    allowed_monitor_dirs: list[str] | None = None
    abuseipdb_api_key: str | None = None
