from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


@dataclass(slots=True)
class ParsedEvent:
    timestamp: datetime
    event_category: str
    event_action: str
    event_outcome: str
    source_type: str
    raw_log: str
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    hostname: str | None = None
    protocol: str | None = None
    http_method: str | None = None
    requested_url: str | None = None
    http_status: int | None = None
    windows_event_id: int | None = None
    parser_status: str = "parsed"
    extra_data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            self.timestamp = self.timestamp.replace(tzinfo=timezone.utc)
        else:
            self.timestamp = self.timestamp.astimezone(timezone.utc)


@dataclass(slots=True)
class ParseResult:
    line_number: int
    raw_line: str
    event: ParsedEvent | None = None
    error_reason: str | None = None

    @property
    def ok(self) -> bool:
        return self.event is not None and self.error_reason is None


class BaseLogParser:
    source_type: str = "unknown"

    def parse_line(self, line: str, line_number: int = 1) -> ParseResult:
        raise NotImplementedError

    def iter_file(self, file_path: Path, start_line: int = 1) -> Iterator[ParseResult]:
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            for idx, raw_line in enumerate(handle, start=1):
                if idx < start_line:
                    continue
                stripped = raw_line.rstrip("\r\n")
                if not stripped.strip():
                    continue
                yield self.parse_line(stripped, line_number=idx)
