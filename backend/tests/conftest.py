from __future__ import annotations

import os
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.database.session import Base, get_db
from app.detection.engine import seed_default_rules
from app.main import create_app


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_sentinellog.db"
    upload_dir = tmp_path / "uploads"
    monitor_dir = tmp_path / "monitored"
    upload_dir.mkdir(parents=True, exist_ok=True)
    monitor_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("SENTINELLOG_DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("SENTINELLOG_UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("SENTINELLOG_ALLOWED_MONITOR_DIRS", str(monitor_dir))
    get_settings.cache_clear()

    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    db = TestingSessionLocal()
    seed_default_rules(db)
    db.close()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app = create_app()
    app.dependency_overrides[get_db] = override_get_db

    # Patch SessionLocal inside live_monitor module so polling uses the test DB
    import app.monitoring.live_monitor as lm_mod
    monkeypatch.setattr(lm_mod, "SessionLocal", TestingSessionLocal)

    yield {
        "app": app,
        "client": TestClient(app),
        "SessionLocal": TestingSessionLocal,
        "monitor_dir": monitor_dir,
        "tmp_path": tmp_path,
    }

    get_settings.cache_clear()
