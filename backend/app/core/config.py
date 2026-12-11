from __future__ import annotations

from pathlib import Path
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_prefix="SENTINELLOG_",
        extra="ignore",
    )

    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'data' / 'sentinellog.db').as_posix()}"
    upload_dir: str = str(BACKEND_DIR / "data" / "uploads")
    max_upload_mb: int = 50
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    allowed_monitor_dirs: str = ""
    abuseipdb_api_key: str = ""
    local_timezone: str = "UTC"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def allowed_monitor_paths(self) -> list[Path]:
        paths: list[Path] = []
        default_samples = (PROJECT_ROOT / "sample_logs").resolve()
        paths.append(default_samples)
        default_data = (BACKEND_DIR / "data").resolve()
        paths.append(default_data)
        if self.allowed_monitor_dirs.strip():
            for raw in self.allowed_monitor_dirs.split(","):
                cleaned = raw.strip()
                if cleaned:
                    paths.append(Path(cleaned).expanduser().resolve())
        return paths


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    Path(settings.upload_dir).mkdir(parents=True, exist_ok=True)
    db_path_prefix = "sqlite:///"
    if settings.database_url.startswith(db_path_prefix) and ":memory:" not in settings.database_url:
        db_file = Path(settings.database_url[len(db_path_prefix):])
        db_file.parent.mkdir(parents=True, exist_ok=True)
    return settings
