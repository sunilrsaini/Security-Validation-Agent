from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any, Optional
import json
import asyncio
from datetime import datetime, timezone

from src.database import get_db, AsyncSessionLocal
from src.models.vulnerability import Finding
from src.models.orchestration import Scan
from src.models.iam import SystemAuditEvent

router = APIRouter()

class NotificationWebSocketManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                self.disconnect(connection)

ws_manager = NotificationWebSocketManager()

async def get_live_notifications(db: AsyncSession) -> List[Dict[str, Any]]:
    """
    Computes real-time notifications dynamically from PostgreSQL tables:
    findings, scans, and system_audit_events.
    """
    notifications = []
    notif_id = 1

    # 1. Fetch latest critical and high findings
    try:
        findings_query = (
            select(Finding)
            .where(Finding.severity.in_(["CRITICAL", "HIGH"]))
            .order_by(Finding.created_at.desc())
            .limit(3)
        )
        f_res = await db.execute(findings_query)
        for f in f_res.scalars().all():
            notifications.append({
                "id": notif_id,
                "title": f"{f.cve or f.rule_id or 'VULN'}: {f.title}",
                "time": "Active",
                "level": "critical" if f.severity == "CRITICAL" else "warning",
                "target": f.project_name or f.file_path or "Target Project",
                "unread": True,
                "category": "FINDING"
            })
            notif_id += 1
    except Exception as e:
        print("[Notifications] Error reading findings:", e)

    # 2. Fetch latest scans
    try:
        scans_query = select(Scan).order_by(Scan.created_at.desc()).limit(2)
        s_res = await db.execute(scans_query)
        for s in s_res.scalars().all():
            notifications.append({
                "id": notif_id,
                "title": f"Differential Benchmark Passed ({s.id})",
                "time": s.duration or "Recently",
                "level": "info",
                "target": s.project_name or "Fleet",
                "unread": False,
                "category": "SCAN"
            })
            notif_id += 1
    except Exception as e:
        print("[Notifications] Error reading scans:", e)

    # 3. Fetch latest high-impact audit events
    try:
        audit_query = select(SystemAuditEvent).order_by(SystemAuditEvent.id.desc()).limit(2)
        a_res = await db.execute(audit_query)
        for a in a_res.scalars().all():
            notifications.append({
                "id": notif_id,
                "title": f"{a.action} by {a.actor}",
                "time": "Recorded",
                "level": "info",
                "target": a.target or "Core Infrastructure",
                "unread": False,
                "category": "AUDIT"
            })
            notif_id += 1
    except Exception as e:
        print("[Notifications] Error reading audit events:", e)

    return notifications

@router.get("/notifications")
async def list_notifications(db: AsyncSession = Depends(get_db)):
    """
    REST endpoint to fetch live notifications calculated directly from database records.
    """
    return await get_live_notifications(db)

@router.websocket("/ws/notifications")
async def websocket_notifications(websocket: WebSocket):
    """
    Live WebSocket notification channel.
    Streams initial notifications upon connection and broadcasts real-time security events.
    """
    await ws_manager.connect(websocket)
    try:
        async with AsyncSessionLocal() as session:
            initial = await get_live_notifications(session)
            await websocket.send_json({
                "type": "INITIAL_NOTIFICATIONS",
                "notifications": initial,
                "timestamp": datetime.now(timezone.utc).isoformat()
            })

        while True:
            # Keepalive listener / message receiver
            message = await websocket.receive_text()
            if message == "ping":
                await websocket.send_json({"type": "PONG"})
            elif message == "refresh":
                async with AsyncSessionLocal() as session:
                    refreshed = await get_live_notifications(session)
                    await websocket.send_json({
                        "type": "REFRESH_NOTIFICATIONS",
                        "notifications": refreshed
                    })
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as err:
        print("[WS Notifications] Error:", err)
        ws_manager.disconnect(websocket)

@router.post("/notifications/broadcast")
async def broadcast_notification(payload: dict):
    """
    Trigger real-time broadcast of a new notification event across all active WebSocket clients.
    """
    await ws_manager.broadcast({
        "type": "NEW_NOTIFICATION",
        "notification": payload,
        "timestamp": datetime.now(timezone.utc).isoformat()
    })
    return {"status": "broadcasted"}
