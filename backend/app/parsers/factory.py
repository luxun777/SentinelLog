from __future__ import annotations

from pathlib import Path

from app.parsers.base import BaseLogParser
from app.parsers.linux_auth import LinuxAuthParser
from app.parsers.web_access import WebAccessParser
from app.parsers.windows_security import WindowsSecurityParser

SUPPORTED_SOURCE_TYPES = {"linux_auth", "apache_access", "nginx_access", "windows_security"}


def get_parser(source_type: str) -> BaseLogParser:
    if source_type == "linux_auth":
        return LinuxAuthParser()
    if source_type == "apache_access":
        return WebAccessParser("apache_access")
    if source_type == "nginx_access":
        return WebAccessParser("nginx_access")
    if source_type == "windows_security":
        return WindowsSecurityParser()
    raise ValueError(f"Unsupported source_type '{source_type}'.")


def detect_source_type(file_path: Path, filename_hint: str | None = None) -> str:
    name = (filename_hint or file_path.name).lower()
    suffix = file_path.suffix.lower()

    if suffix in {".csv", ".json"}:
        return "windows_security"
    if "nginx" in name:
        return "nginx_access"
    if "apache" in name or "httpd" in name:
        return "apache_access"
    if "auth" in name or "secure" in name or "ssh" in name:
        return "linux_auth"

    # Inspect up to the first 10 non-empty lines to infer log format
    sample_lines: list[str] = []
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped:
                sample_lines.append(stripped)
                if len(sample_lines) >= 10:
                    break

    if not sample_lines:
        return "linux_auth"

    first = sample_lines[0]
    if first.startswith("{") or first.startswith("["):
        return "windows_security"

    for candidate in ("linux_auth", "apache_access", "nginx_access"):
        parser = get_parser(candidate)
        if any(parser.parse_line(line, idx).ok for idx, line in enumerate(sample_lines, start=1)):
            return candidate

    # Fallback check for web access pattern
    if '"GET ' in first or '"POST ' in first or '"HEAD ' in first:
        return "apache_access"

    return "linux_auth"
