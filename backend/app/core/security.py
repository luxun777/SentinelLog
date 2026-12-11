from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Iterable

ALLOWED_UPLOAD_EXTENSIONS = {".log", ".txt", ".csv", ".json"}
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(filename: str) -> str:
    base = Path(filename).name.strip()
    if not base:
        return "uploaded.log"
    sanitized = SAFE_FILENAME_RE.sub("_", base)
    return sanitized.lstrip(".") or "uploaded.log"


def validate_upload_extension(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise ValueError(
            f"Unsupported file extension '{ext or '(none)'}'. "
            f"Allowed types: {', '.join(sorted(ALLOWED_UPLOAD_EXTENSIONS))}"
        )
    return ext


def validate_monitor_path(raw_path: str, allowed_roots: Iterable[Path]) -> Path:
    if not raw_path or not raw_path.strip():
        raise ValueError("Log file path cannot be empty.")
    candidate = Path(raw_path.strip()).expanduser()
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise ValueError(f"Invalid path: {exc}") from exc

    if not resolved.is_absolute():
        raise ValueError("Monitoring path must resolve to an absolute path.")

    # Prevent UNC network shares on Windows unless explicitly allowed
    if str(resolved).startswith("\\\\"):
        raise ValueError("Network UNC paths are not permitted for local log monitoring.")

    roots = [r.resolve(strict=False) for r in allowed_roots]
    if not any(_is_within(resolved, root) for root in roots):
        allowed_str = "; ".join(str(r) for r in roots)
        raise ValueError(
            f"Path '{resolved}' is outside the approved monitoring directories ({allowed_str}). "
            "Add the directory in Settings or SENTINELLOG_ALLOWED_MONITOR_DIRS."
        )

    if resolved.exists() and resolved.is_dir():
        raise ValueError("Monitoring path must point to a file, not a directory.")

    return resolved


def _is_within(path: Path, root: Path) -> bool:
    if path == root:
        return True
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def classify_ip(ip_str: str | None) -> dict[str, object]:
    if not ip_str:
        return {
            "ip": None,
            "is_valid": False,
            "version": None,
            "classification": "unknown",
            "is_private": False,
            "is_loopback": False,
            "is_reserved": False,
        }
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return {
            "ip": ip_str,
            "is_valid": False,
            "version": None,
            "classification": "invalid",
            "is_private": False,
            "is_loopback": False,
            "is_reserved": False,
        }

    if addr.is_loopback:
        classification = "loopback"
    elif addr.is_private:
        classification = "private"
    elif addr.is_multicast:
        classification = "multicast"
    elif addr.is_reserved or addr.is_link_local or addr.is_unspecified:
        classification = "reserved"
    else:
        classification = "public"

    return {
        "ip": str(addr),
        "is_valid": True,
        "version": addr.version,
        "classification": classification,
        "is_private": bool(addr.is_private),
        "is_loopback": bool(addr.is_loopback),
        "is_reserved": bool(addr.is_reserved or addr.is_link_local or addr.is_unspecified),
    }
