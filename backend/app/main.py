from __future__ import annotations

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import alerts, analytics, events, ingestion, ip_analysis, monitoring, reports, rules, settings
from app.core.config import get_settings
from app.database.session import Base, SessionLocal, engine
from app.detection.engine import seed_default_rules
from app.monitoring.live_monitor import live_monitor


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_default_rules(db)
    finally:
        db.close()

    live_monitor.ensure_loop_started()
    try:
        yield
    finally:
        await live_monitor.shutdown()


def create_app() -> FastAPI:
    app_settings = get_settings()
    app = FastAPI(
        title="SentinelLog Security Log Analyzer API",
        version="1.0.0",
        description="Real-time local SOC log ingestion, rule-based threat detection, investigation, and reporting API.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=app_settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(ingestion.router)
    app.include_router(events.router)
    app.include_router(alerts.router)
    app.include_router(analytics.router)
    app.include_router(ip_analysis.router)
    app.include_router(rules.router)
    app.include_router(reports.router)
    app.include_router(monitoring.router)
    app.include_router(monitoring.ws_router)
    app.include_router(settings.router)

    @app.get("/api/health", tags=["Health"])
    def health_check():
        return {"status": "ok", "service": "SentinelLog"}

    return app


app = create_app()
