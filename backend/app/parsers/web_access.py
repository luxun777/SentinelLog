from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

from app.parsers.base import BaseLogParser, ParseResult, ParsedEvent

# Combined / Common Log Format (Apache & Nginx), with optional leading vhost
WEB_ACCESS_RE = re.compile(
    r"^(?:(?P<vhost>[A-Za-z0-9._:-]+)\s+)?"
    r"(?P<ip>\S+)\s+"
    r"(?P<ident>\S+)\s+"
    r"(?P<user>\S+)\s+"
    r"\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+'
    r"(?P<status>\d{3})\s+"
    r"(?P<bytes>\S+)"
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
    r"(?P<tail>.*)$"
)

REQUEST_LINE_RE = re.compile(
    r"^(?P<method>[A-Z]+)\s+(?P<url>\S+)(?:\s+(?P<proto>HTTP/\d+(?:\.\d+)?))?$"
)


class WebAccessParser(BaseLogParser):
    def __init__(self, source_type: str = "apache_access") -> None:
        if source_type not in {"apache_access", "nginx_access"}:
            raise ValueError(f"Unsupported web log source_type '{source_type}'.")
        self.source_type = source_type

    def parse_line(self, line: str, line_number: int = 1) -> ParseResult:
        raw = line.strip()
        if not raw:
            return ParseResult(line_number=line_number, raw_line=line, error_reason="Empty log line.")

        match = WEB_ACCESS_RE.match(raw)
        if not match:
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                error_reason="Line does not match Apache/Nginx Common or Combined Log Format.",
            )

        ip_raw = match.group("ip")
        try:
            ipaddress.ip_address(ip_raw)
            source_ip = ip_raw
        except ValueError:
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                error_reason=f"Invalid client IP address '{ip_raw}' in web access log.",
            )

        ts_raw = match.group("ts")
        try:
            timestamp = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        except ValueError:
            try:
                timestamp = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S").replace(tzinfo=timezone.utc)
            except ValueError as exc:
                return ParseResult(
                    line_number=line_number,
                    raw_line=line,
                    error_reason=f"Invalid web access timestamp '{ts_raw}': {exc}",
                )

        status_code = int(match.group("status"))
        request_str = match.group("request").strip()
        http_method: str | None = None
        requested_url: str | None = None
        protocol: str | None = None

        if request_str:
            req_match = REQUEST_LINE_RE.match(request_str)
            if req_match:
                http_method = req_match.group("method")
                requested_url = req_match.group("url")
                protocol = req_match.group("proto")
            else:
                return ParseResult(
                    line_number=line_number,
                    raw_line=line,
                    error_reason=f"Malformed HTTP request section '{request_str}'.",
                )

        username = match.group("user")
        if username == "-":
            username = None

        bytes_raw = match.group("bytes")
        bytes_sent = int(bytes_raw) if bytes_raw.isdigit() else 0

        outcome = "success" if status_code < 400 else "failure"
        extra = {
            "http_status": status_code,
            "bytes_sent": bytes_sent,
            "vhost": match.group("vhost"),
            "referer": None if match.group("referer") in {None, "-"} else match.group("referer"),
            "user_agent": None if match.group("ua") in {None, "-"} else match.group("ua"),
        }

        return ParseResult(
            line_number=line_number,
            raw_line=line,
            event=ParsedEvent(
                timestamp=timestamp,
                source_ip=source_ip,
                username=username,
                hostname=match.group("vhost"),
                event_category="web",
                event_action="http_request",
                event_outcome=outcome,
                source_type=self.source_type,
                protocol=protocol or "HTTP",
                http_method=http_method,
                requested_url=requested_url,
                http_status=status_code,
                raw_log=line,
                extra_data=extra,
            ),
        )
