from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

from app.parsers.base import BaseLogParser, ParseResult, ParsedEvent

# Traditional syslog: "Dec 11 09:15:22 web-01 sshd[1234]: message"
SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

# ISO-8601 syslog: "2026-12-11T09:15:22.123456+00:00 web-01 sshd[1234]: message"
ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

REPEATED_MSG_RE = re.compile(r"^message\s+repeated\s+(?P<count>\d+)\s+times:\s*\[\s*(?P<inner>.+?)\s*\]$")

SSH_FAILED_RE = re.compile(
    r"^Failed\s+(?P<method>\S+)\s+for\s+(?:(?P<invalid>invalid\s+user)\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)(?:\s+(?P<proto>\S+))?"
)

SSH_MAX_AUTH_RE = re.compile(
    r"^(?:error:\s+maximum\s+authentication\s+attempts\s+exceeded\s+for|"
    r"Disconnecting\s+(?:authenticating|invalid)\s+user)\s+"
    r"(?:(?P<invalid>invalid\s+user)\s+)?(?P<user>\S+)\s+"
    r"(?:from\s+)?(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)

SSH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)(?:\s+(?P<proto>\S+))?"
)

SSH_INVALID_USER_RE = re.compile(
    r"^Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)

SSH_DISCONNECTED_AUTH_RE = re.compile(
    r"^(?:Disconnected|Received\s+disconnect|Connection\s+closed|Connection\s+reset)\s+(?:from|by)\s+"
    r"(?:(?:authenticating|invalid)\s+user\s+)?(?:(?P<user>\S+)\s+)?(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)

PAM_AUTH_HEADER_RE = re.compile(r"^pam_unix\((?P<service>[^:]+):auth\):\s+authentication\s+failure;(?P<rest>.*)$")
PAM_RHOST_RE = re.compile(r"\brhost=([^\s]+)")
PAM_USER_RE = re.compile(r"\buser=([^\s]+)")
PAM_SESSION_RE = re.compile(
    r"^pam_unix\((?P<service>[^:]+):session\):\s+session\s+(?P<state>opened|closed)\s+for\s+user\s+(?P<user>[^\s(]+)"
)

SUDO_CMD_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*.*?(?:USER=(?P<target_user>\S+)\s*;\s*)?COMMAND=(?P<cmd>.+)$"
)

ACCT_MGMT_USER_RE = re.compile(r"\b(?:name|user|account)=([^\s,]+)")

KNOWN_SYSLOG_PROCS = {
    "sshd",
    "sudo",
    "su",
    "login",
    "cron",
    "systemd",
    "systemd-logind",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupdel",
    "passwd",
    "chpasswd",
    "polkitd",
    "dbus-daemon",
}


def _validate_ip(raw_ip: str | None) -> str | None:
    if not raw_ip or raw_ip == "-":
        return None
    cleaned = raw_ip.strip().strip("[]")
    ipaddress.ip_address(cleaned)
    return cleaned


def _parse_syslog_timestamp(ts_str: str, is_iso: bool) -> datetime:
    if is_iso:
        normalized = ts_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    now = datetime.now(timezone.utc)
    cleaned = re.sub(r"\s+", " ", ts_str.strip())
    parsed = datetime.strptime(f"{now.year} {cleaned}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    if (parsed - now).days > 1:
        parsed = parsed.replace(year=now.year - 1)
    return parsed


class LinuxAuthParser(BaseLogParser):
    source_type = "linux_auth"

    def parse_line(self, line: str, line_number: int = 1) -> ParseResult:
        raw = line.strip()
        if not raw:
            return ParseResult(line_number=line_number, raw_line=line, error_reason="Empty log line.")

        is_iso = False
        match = ISO_SYSLOG_RE.match(raw)
        if match:
            is_iso = True
        else:
            match = SYSLOG_RE.match(raw)

        if not match:
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                error_reason="Line does not match Linux syslog/auth.log timestamp and process header format.",
            )

        try:
            timestamp = _parse_syslog_timestamp(match.group("ts"), is_iso=is_iso)
        except ValueError as exc:
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                error_reason=f"Invalid syslog timestamp '{match.group('ts')}': {exc}",
            )

        hostname = match.group("host")
        proc = match.group("proc").lower()
        pid = match.group("pid")
        msg = match.group("msg").strip()
        extra: dict[str, object] = {"process": match.group("proc"), "pid": pid}

        rep_match = REPEATED_MSG_RE.match(msg)
        if rep_match:
            extra["repeated_count"] = int(rep_match.group("count"))
            msg = rep_match.group("inner").strip()

        # 1. SSH Failed password / keyboard-interactive / none
        m = SSH_FAILED_RE.match(msg)
        if m:
            try:
                source_ip = _validate_ip(m.group("ip"))
            except ValueError:
                return ParseResult(
                    line_number=line_number,
                    raw_line=line,
                    error_reason=f"Malformed source IP '{m.group('ip')}' in SSH failed login event.",
                )
            extra.update(
                {
                    "auth_method": m.group("method"),
                    "port": int(m.group("port")),
                    "invalid_user": bool(m.group("invalid")),
                }
            )
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    username=m.group("user"),
                    hostname=hostname,
                    event_category="authentication",
                    event_action="ssh_login",
                    event_outcome="failure",
                    source_type=self.source_type,
                    protocol=m.group("proto") or "ssh",
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        # 1b. SSH max auth attempts exceeded / disconnecting due to too many failures
        m = SSH_MAX_AUTH_RE.match(msg)
        if m:
            try:
                source_ip = _validate_ip(m.group("ip"))
            except ValueError:
                return ParseResult(
                    line_number=line_number,
                    raw_line=line,
                    error_reason=f"Malformed source IP '{m.group('ip')}' in SSH max auth failure event.",
                )
            extra["port"] = int(m.group("port"))
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    username=m.group("user"),
                    hostname=hostname,
                    event_category="authentication",
                    event_action="ssh_login",
                    event_outcome="failure",
                    source_type=self.source_type,
                    protocol="ssh",
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        # 2. SSH Accepted password / publickey
        m = SSH_ACCEPTED_RE.match(msg)
        if m:
            try:
                source_ip = _validate_ip(m.group("ip"))
            except ValueError:
                return ParseResult(
                    line_number=line_number,
                    raw_line=line,
                    error_reason=f"Malformed source IP '{m.group('ip')}' in SSH accepted login event.",
                )
            extra.update({"auth_method": m.group("method"), "port": int(m.group("port"))})
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    username=m.group("user"),
                    hostname=hostname,
                    event_category="authentication",
                    event_action="ssh_login",
                    event_outcome="success",
                    source_type=self.source_type,
                    protocol=m.group("proto") or "ssh",
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        # 3. Invalid user probe
        m = SSH_INVALID_USER_RE.match(msg)
        if m:
            try:
                source_ip = _validate_ip(m.group("ip"))
            except ValueError:
                return ParseResult(
                    line_number=line_number,
                    raw_line=line,
                    error_reason=f"Malformed source IP '{m.group('ip')}' in SSH invalid user event.",
                )
            if m.group("port"):
                extra["port"] = int(m.group("port"))
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    username=m.group("user"),
                    hostname=hostname,
                    event_category="authentication",
                    event_action="ssh_invalid_user",
                    event_outcome="failure",
                    source_type=self.source_type,
                    protocol="ssh",
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        # 4. Disconnected / Closed / Reset during auth
        m = SSH_DISCONNECTED_AUTH_RE.match(msg)
        if m:
            try:
                source_ip = _validate_ip(m.group("ip"))
            except ValueError:
                return ParseResult(
                    line_number=line_number,
                    raw_line=line,
                    error_reason=f"Malformed source IP '{m.group('ip')}' in SSH disconnect event.",
                )
            extra["port"] = int(m.group("port"))
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    username=m.group("user"),
                    hostname=hostname,
                    event_category="authentication",
                    event_action="ssh_disconnect",
                    event_outcome="unknown",
                    source_type=self.source_type,
                    protocol="ssh",
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        # 5. PAM authentication failure
        m = PAM_AUTH_HEADER_RE.match(msg)
        if m:
            rest = m.group("rest")
            rhost_m = PAM_RHOST_RE.search(rest)
            user_m = PAM_USER_RE.search(rest)
            source_ip = None
            if rhost_m:
                try:
                    source_ip = _validate_ip(rhost_m.group(1))
                except ValueError:
                    source_ip = None
            username = user_m.group(1) if user_m else None
            service = m.group("service")
            extra["pam_service"] = service
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    username=username,
                    hostname=hostname,
                    event_category="authentication",
                    event_action="pam_authentication",
                    event_outcome="failure",
                    source_type=self.source_type,
                    protocol="ssh" if "ssh" in service.lower() else None,
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        # 5b. PAM session opened / closed
        m = PAM_SESSION_RE.match(msg)
        if m:
            service = m.group("service")
            state = m.group("state")
            extra["pam_service"] = service
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    username=m.group("user"),
                    hostname=hostname,
                    event_category="authentication" if "ssh" in service.lower() or "sudo" in service.lower() or "su" == service.lower() else "system",
                    event_action=f"session_{state}",
                    event_outcome="success",
                    source_type=self.source_type,
                    protocol="ssh" if "ssh" in service.lower() else None,
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        # 6. Sudo command execution
        if proc == "sudo":
            m = SUDO_CMD_RE.match(msg)
            if m:
                extra["target_user"] = m.group("target_user")
                extra["command"] = m.group("cmd").strip()
                return ParseResult(
                    line_number=line_number,
                    raw_line=line,
                    event=ParsedEvent(
                        timestamp=timestamp,
                        username=m.group("user"),
                        hostname=hostname,
                        event_category="privilege",
                        event_action="sudo_command",
                        event_outcome="success",
                        source_type=self.source_type,
                        raw_log=line,
                        extra_data=extra,
                    ),
                )

        # 7. Linux account management tools (useradd, usermod, passwd, groupadd)
        if proc in {"useradd", "usermod", "userdel", "groupadd", "groupdel", "passwd", "chpasswd"}:
            user_m = ACCT_MGMT_USER_RE.search(msg)
            outcome = "failure" if "failed" in msg.lower() or "error" in msg.lower() else "success"
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    username=user_m.group(1) if user_m else None,
                    hostname=hostname,
                    event_category="account_management",
                    event_action=proc,
                    event_outcome=outcome,
                    source_type=self.source_type,
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        # 8. Other recognized auth/system syslog processes (e.g. sshd info, CRON, systemd-logind, su, login)
        if proc in KNOWN_SYSLOG_PROCS:
            outcome = "unknown"
            action = f"{proc}_event"
            if "session opened" in msg.lower():
                action = "session_opened"
                outcome = "success"
            elif "session closed" in msg.lower():
                action = "session_closed"
                outcome = "success"
            elif "failed" in msg.lower() or "error" in msg.lower():
                outcome = "failure"
            return ParseResult(
                line_number=line_number,
                raw_line=line,
                event=ParsedEvent(
                    timestamp=timestamp,
                    hostname=hostname,
                    event_category="authentication" if proc in {"sshd", "su", "login"} else "system",
                    event_action=action,
                    event_outcome=outcome,
                    source_type=self.source_type,
                    protocol="ssh" if proc == "sshd" else None,
                    parser_status="partial",
                    raw_log=line,
                    extra_data=extra,
                ),
            )

        return ParseResult(
            line_number=line_number,
            raw_line=line,
            error_reason=f"Unsupported or unrecognized auth syslog process '{match.group('proc')}'.",
        )
