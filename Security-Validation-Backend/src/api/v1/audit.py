from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional, Dict, Any

from src.database import get_db
from src.services.audit_service import AuditService

router = APIRouter()

def serialize_event(ev) -> dict:
    return {
        "id": ev.id,
        "timestamp": ev.timestamp,
        "actor": ev.actor,
        "action": ev.action,
        "target": ev.target,
        "status": ev.status,
        "ipAddress": ev.ip_address,
        "ip_address": ev.ip_address,
        "digest": ev.digest,
        "projectId": ev.project_id,
        "project_id": ev.project_id,
        "projectName": ev.project_name,
        "project_name": ev.project_name,
        "category": ev.category,
    }

@router.get("/events")
async def list_audit_events(
    project_id: Optional[str] = Query(None, description="Filter by project ID"),
    category: Optional[str] = Query(None, description="Filter by category"),
    status: Optional[str] = Query(None, description="Filter by status"),
    search: Optional[str] = Query(None, description="Search query"),
    db: AsyncSession = Depends(get_db)
):
    """List system audit log events from PostgreSQL."""
    events = await AuditService.list_events(
        db,
        project_id=project_id,
        category=category,
        status=status,
        search=search,
    )
    return [serialize_event(e) for e in events]

@router.post("/events")
async def create_audit_event(
    event_data: dict,
    db: AsyncSession = Depends(get_db)
):
    """Record a new tamper-evident system audit event."""
    ev = await AuditService.create_event(db, event_data)
    return serialize_event(ev)

@router.get("/worker-nodes")
async def list_worker_nodes():
    """List cluster worker nodes and resource telemetry."""
    return AuditService.list_worker_nodes()

@router.get("/scanner-integrations")
async def list_scanner_integrations():
    """List integrated scanning engines and synchronization status."""
    return AuditService.list_scanner_integrations()

@router.post("/scanner-integrations/{scanner_id}/test")
async def test_scanner_integration(scanner_id: str, db: AsyncSession = Depends(get_db)):
    """
    Executes real-time bidirectional health probe & socket handshake verification
    for a specific scanner engine or connector.
    """
    return await AuditService.test_scanner_engine(db, scanner_id)

@router.post("/scanner-integrations/test-all")
async def test_all_scanner_integrations(db: AsyncSession = Depends(get_db)):
    """
    Runs diagnostic probes concurrently across all 13 integrated scanner engines.
    """
    return await AuditService.test_all_scanner_engines(db)
