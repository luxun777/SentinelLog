from __future__ import annotations

import csv
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.parsers.base import BaseLogParser, ParseResult, ParsedEvent

WINDOWS_EVENT_META: dict[int, tuple[str, str, str]] = {
    4624: ("authentication", "logon", "success"),
    4625: ("authentication", "logon", "failure"),
    4672: ("privilege", "special_privileges_assigned", "success"),
    4688: ("process", "process_created", "success"),
    4720: ("account_management", "account_created", "success"),
    4728: ("account_management", "global_group_member_added", "success"),
    4732: ("account_management", "local_group_member_added", "success"),
    4740: ("account_management", "account_locked_out", "failure"),
    7045: ("service", "service_installed", "success"),
}

MSG_IP_RE = re.compile(r"Source Network Address:\s*([0-9a-fA-F:.]+)")
MSG_USER_RE = re.compile(r"(?:Target|Account)\s*Name:\s*([^\r\n]+)")
DOTNET_DATE_RE = re.compile(r"^/Date\((\d+)(?:[+-]\d+)?\)/$")


def _first_present(record: dict[str, Any], keys: list[str]) -> str | None:
    lower_map = {str(k).strip().lower(): v for k, v in record.items()}
    for key in keys:
        val = lower_map.get(key.lower())
        if val is not None:
            text = str(val).strip()
            if text and text not in {"-", "N/A", "null", "None"}:
                return text
    return None


def _parse_windows_timestamp(raw_ts: str) -> datetime:
    cleaned = raw_ts.strip()
    dotnet = DOTNET_DATE_RE.match(cleaned)
    if dotnet:
        ms = int(dotnet.group(1))
        return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)

    iso_candidate = cleaned.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %H:%M:%S",
        "%d-%m-%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    raise ValueError(f"Unrecognized Windows timestamp format '{raw_ts}'")


def _normalize_ip(raw_ip: str | None) -> str | None:
    if not raw_ip:
        return None
    candidate = raw_ip.strip()
    if candidate in {"-", "::", "0.0.0.0"}:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


class WindowsSecurityParser(BaseLogParser):
    source_type = "windows_security"

    def parse_record(self, record: dict[str, Any], raw_repr: str, line_number: int = 1) -> ParseResult:
        if not isinstance(record, dict):
            return ParseResult(
                line_number=line_number,
                raw_line=raw_repr,
                error_reason="Windows Security log entry must be a JSON object or CSV row.",
            )

        raw_eid = _first_present(record, ["EventID", "Event ID", "Id", "EventCode", "event_id"])
        if not raw_eid:
            return ParseResult(
                line_number=line_number,
                raw_line=raw_repr,
                error_reason="Missing required Windows EventID field.",
            )
        try:
            event_id = int(str(raw_eid).strip())
        except ValueError:
            return ParseResult(
                line_number=line_number,
                raw_line=raw_repr,
                error_reason=f"Invalid numeric Windows EventID '{raw_eid}'.",
            )

        raw_ts = _first_present(
            record,
            ["TimeCreated", "Timestamp", "Date and Time", "SystemTime", "TimeGenerated", "@timestamp"],
        )
        if not raw_ts:
            return ParseResult(
                line_number=line_number,
                raw_line=raw_repr,
                error_reason=f"Missing timestamp for Windows Event ID {event_id}.",
            )
        try:
            timestamp = _parse_windows_timestamp(raw_ts)
        except ValueError as exc:
            return ParseResult(
                line_number=line_number,
                raw_line=raw_repr,
                error_reason=str(exc),
            )

        message = _first_present(record, ["Message", "Description", "Task Category"]) or ""
        username = _first_present(
            record,
            ["TargetUserName", "Account Name", "Username", "SubjectUserName", "MemberName", "User"],
        )
        if not username and message:
            m_user = MSG_USER_RE.search(message)
            if m_user:
                candidate_user = m_user.group(1).strip()
                if candidate_user and candidate_user != "-":
                    username = candidate_user

        raw_ip = _first_present(record, ["IpAddress", "SourceIp", "SourceAddress", "ClientAddress", "SourceIP"])
        if not raw_ip and message:
            m_ip = MSG_IP_RE.search(message)
            if m_ip:
                raw_ip = m_ip.group(1).strip()

        source_ip = _normalize_ip(raw_ip)
        hostname = _first_present(record, ["Computer", "ComputerName", "MachineName", "Hostname", "WorkstationName"])

        if event_id in WINDOWS_EVENT_META:
            category, action, outcome = WINDOWS_EVENT_META[event_id]
        else:
            category, action, outcome = ("system", f"windows_event_{event_id}", "unknown")

        extra: dict[str, Any] = {
            "log_name": _first_present(record, ["LogName", "Channel"]),
            "subject_user": _first_present(record, ["SubjectUserName"]),
            "target_user": _first_present(record, ["TargetUserName"]),
            "process_name": _first_present(record, ["ProcessName", "NewProcessName"]),
            "service_name": _first_present(record, ["ServiceName"]),
            "member_name": _first_present(record, ["MemberName"]),
            "workstation_name": _first_present(record, ["WorkstationName"]),
            "message": message[:1000] if message else None,
        }
        extra = {k: v for k, v in extra.items() if v is not None}

        return ParseResult(
            line_number=line_number,
            raw_line=raw_repr,
            event=ParsedEvent(
                timestamp=timestamp,
                source_ip=source_ip,
                username=username,
                hostname=hostname,
                event_category=category,
                event_action=action,
                event_outcome=outcome,
                source_type=self.source_type,
                windows_event_id=event_id,
                raw_log=raw_repr,
                extra_data=extra,
            ),
        )

    def parse_line(self, line: str, line_number: int = 1) -> ParseResult:
        raw = line.strip()
        if not raw:
            return ParseResult(line_number=line_number, raw_line=line, error_reason="Empty line.")
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                error_reason=f"Malformed JSON Windows Security event: {exc.msg}",
            )
        return self.parse_record(obj, raw_repr=raw, line_number=line_number)

    def iter_file(self, file_path: Path, start_line: int = 1) -> Iterator[ParseResult]:
        suffix = file_path.suffix.lower()
        if suffix == ".csv":
            yield from self._iter_csv(file_path, start_line=start_line)
            return

        # Try JSON array / {"events": [...]} or NDJSON streaming
        with file_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
            first_non_ws = ""
            while True:
                ch = handle.read(1)
                if not ch:
                    break
                if not ch.isspace():
                    first_non_ws = ch
                    break

            handle.seek(0)
            if first_non_ws == "[":
                try:
                    data = json.load(handle)
                except json.JSONDecodeError as exc:
                    yield ParseResult(
                        line_number=1,
                        raw_line=file_path.name,
                        error_reason=f"Invalid JSON array in Windows Security log: {exc.msg}",
                    )
                    return
                if not isinstance(data, list):
                    yield ParseResult(
                        line_number=1,
                        raw_line=file_path.name,
                        error_reason="Expected JSON array of Windows Security event objects.",
                    )
                    return
                for idx, item in enumerate(data, start=1):
                    if idx < start_line:
                        continue
                    yield self.parse_record(item, raw_repr=json.dumps(item, ensure_ascii=False), line_number=idx)
            elif first_non_ws == "{":
                # Could be NDJSON (one object per line) or a single JSON object / {"events": [...]}
                lines = [ln.rstrip("\r\n") for ln in handle if ln.strip()]
                if len(lines) == 1:
                    try:
                        obj = json.loads(lines[0])
                        if isinstance(obj, dict) and isinstance(obj.get("events"), list):
                            for idx, item in enumerate(obj["events"], start=1):
                                if idx < start_line:
                                    continue
                                yield self.parse_record(
                                    item,
                                    raw_repr=json.dumps(item, ensure_ascii=False),
                                    line_number=idx,
                                )
                            return
                        elif isinstance(obj, dict):
                            if start_line <= 1:
                                yield self.parse_record(obj, raw_repr=lines[0], line_number=1)
                            return
                    except json.JSONDecodeError:
                        pass
                # Treat as NDJSON line by line
                for idx, ln in enumerate(lines, start=1):
                    if idx < start_line:
                        continue
                    yield self.parse_line(ln, line_number=idx)
            else:
                for idx, raw_line in enumerate(handle, start=1):
                    if idx < start_line:
                        continue
                    stripped = raw_line.rstrip("\r\n")
                    if not stripped.strip():
                        continue
                    yield self.parse_line(stripped, line_number=idx)

    def _iter_csv(self, file_path: Path, start_line: int = 1) -> Iterator[ParseResult]:
        with file_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                yield ParseResult(
                    line_number=1,
                    raw_line="",
                    error_reason="Windows Security CSV file has no header row.",
                )
                return
            for idx, row in enumerate(reader, start=2):  # header is line 1
                if idx < start_line:
                    continue
                if None in row and row[None]:
                    yield ParseResult(
                        line_number=idx,
                        raw_line=json.dumps(row, ensure_ascii=False, default=str),
                        error_reason="Malformed CSV row with unexpected extra columns.",
                    )
                    continue
                yield self.parse_record(
                    row,
                    raw_repr=json.dumps(row, ensure_ascii=False),
                    line_number=idx,
                )
