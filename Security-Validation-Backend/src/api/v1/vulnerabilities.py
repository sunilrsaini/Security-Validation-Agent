from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List

from src.database import get_db
from src.schemas.vulnerability import (
    ScanReportCreate, ScanReportResponse,
    FindingCreate, FindingResponse
)
from src.services.vulnerability_service import VulnerabilityService

router = APIRouter()

@router.post("/reports", response_model=ScanReportResponse)
async def create_report(report_in: ScanReportCreate, db: AsyncSession = Depends(get_db)):
    """Initialize a new scan report."""
    new_report = await VulnerabilityService.create_scan_report(db, report_in)
    return ScanReportResponse(
        id=new_report.id,
        project_id=new_report.project_id,
        module_id=new_report.module_id,
        status=new_report.status,
        created_at=new_report.created_at,
        findings=[]
    )

@router.get("/reports/project/{project_id}", response_model=List[ScanReportResponse])
async def list_project_reports(project_id: str, db: AsyncSession = Depends(get_db)):
    """Get all scan reports (and findings) for a specific project."""
    reports = await VulnerabilityService.get_reports_by_project(db, project_id)
    
    response = []
    for r in reports:
        findings_resp = []
        for f in r.findings:
            findings_resp.append(FindingResponse(
                id=f.id,
                scan_report_id=f.scan_report_id,
                ruleId=f.rule_id,
                severity=f.severity,
                title=f.title,
                description=f.description,
                filePath=f.file_path,
                lineNumber=f.line_number,
                agentSource=f.agent_source,
                status=f.status
            ))
            
        response.append(ScanReportResponse(
            id=r.id,
            project_id=r.project_id,
            module_id=r.module_id,
            status=r.status,
            created_at=r.created_at,
            findings=findings_resp
        ))
    return response

@router.post("/findings", response_model=FindingResponse)
async def add_finding(finding_in: FindingCreate, db: AsyncSession = Depends(get_db)):
    """Save an AI agent finding/vulnerability."""
    new_finding = await VulnerabilityService.add_finding(db, finding_in)
    return FindingResponse(
        id=new_finding.id,
        scan_report_id=new_finding.scan_report_id,
        ruleId=new_finding.rule_id,
        severity=new_finding.severity,
        title=new_finding.title,
        description=new_finding.description,
        filePath=new_finding.file_path,
        lineNumber=new_finding.line_number,
        agentSource=new_finding.agent_source,
        status=new_finding.status
    )
