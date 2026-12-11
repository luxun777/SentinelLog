from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import LogSource
from app.monitoring.live_monitor import get_effective_allowed_roots, live_monitor, ws_manager
from app.schemas.schemas import MonitoredSourceOut, MonitorStartRequest, MonitorStopRequest

router = APIRouter(prefix="/api/monitoring", tags=["Live Monitoring"])
ws_router = APIRouter(tags=["WebSockets"])


@router.post("/start", response_model=MonitoredSourceOut)
async def start_monitoring(payload: MonitorStartRequest, db: Session = Depends(get_db)):
    try:
        source = live_monitor.start_source(
            db=db,
            file_path=payload.file_path,
            source_type=payload.source_type,
            name=payload.name,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    live_monitor.ensure_loop_started()
    await live_monitor.poll_once()
    db.refresh(source)
    return source


@router.post("/stop", response_model=MonitoredSourceOut)
def stop_monitoring(payload: MonitorStopRequest, db: Session = Depends(get_db)):
    try:
        return live_monitor.stop_source(db=db, source_id=payload.source_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/status")
def monitoring_status(db: Session = Depends(get_db)):
    sources = list(
        db.scalars(
            select(LogSource)
            .where(LogSource.file_path.isnot(None))
            .order_by(desc(LogSource.updated_at))
        ).all()
    )
    allowed_roots = [str(p) for p in get_effective_allowed_roots(db)]
    return {
        "active_count": sum(1 for s in sources if s.is_monitored),
        "allowed_directories": allowed_roots,
        "sources": [MonitoredSourceOut.model_validate(s) for s in sources],
    }


@ws_router.websocket("/ws/events")
async def websocket_events(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "message": "SentinelLog live stream connected."})
        while True:
            # Keep connection alive and acknowledge client pings
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)
