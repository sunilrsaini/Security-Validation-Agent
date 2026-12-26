import json
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Optional, Dict, Any

from src.database import get_db
from src.models.portfolio import Project
from src.schemas.orchestration import ValidationScanRequest, ScanResponse, FindingResponse
from src.services.orchestration_service import OrchestrationService
from src.services.pdf_generator_service import PDFGeneratorService

router = APIRouter()

def serialize_scan(s) -> dict:
    return OrchestrationService.serialize_scan(s)

@router.post("/validation-scan/stream")
async def stream_validation_scan_endpoint(
    payload: ValidationScanRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Live Streaming Endpoint for Multi-Agent Security Validation.
    Streams Server-Sent Events (SSE) representing real-time agent execution,
    background stdout logs, phases 1-5, detected findings, and final attestation decision.
    """
    async def sse_generator():
        try:
            async for event in OrchestrationService.stream_validation_scan(payload, db=db):
                yield f"data: {json.dumps(event)}\n\n"
        except Exception as e:
            err_event = {"event": "ERROR", "error": str(e)}
            yield f"data: {json.dumps(err_event)}\n\n"

    return StreamingResponse(
        sse_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )

@router.post("/validation-scan", status_code=status.HTTP_201_CREATED)
async def launch_validation_scan(
    payload: ValidationScanRequest,
    stream: bool = Query(False, description="Enable real-time SSE event streaming"),
    db: AsyncSession = Depends(get_db)
):
    """
    Launch Live Interactive Validation Scan.
    Supports either synchronous completion or live SSE event streaming.
    """
    if stream:
        return await stream_validation_scan_endpoint(payload, db)

    try:
        scan_response = await OrchestrationService.run_validation_scan(db, payload)
        return scan_response
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Security Validation Scan execution failed: {str(e)}"
        )

@router.post("/scans", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def launch_scan_alias(
    payload: ValidationScanRequest,
    db: AsyncSession = Depends(get_db)
):
    """Alias for /validation-scan"""
    return await launch_validation_scan(payload, stream=False, db=db)

@router.get("/scans", response_model=List[ScanResponse])
async def list_scans(
    project_id: Optional[str] = Query(None, description="Filter scans by Project ID"),
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves all recorded scans from PostgreSQL, optionally filtered by project_id.
    """
    scans = await OrchestrationService.list_scans(db, project_id=project_id)
    return [serialize_scan(s) for s in scans]

@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_scan_details(
    scan_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves full details of a specific scan execution by scan_id.
    """
    scan = await OrchestrationService.get_scan_by_id(db, scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan {scan_id} not found.")
    return serialize_scan(scan)

@router.get("/scans/{scan_id}/findings", response_model=List[FindingResponse])
async def get_scan_findings(
    scan_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves all vulnerability findings recorded for a specific scan.
    """
    findings = await OrchestrationService.get_scan_findings(db, scan_id)
    return [
        FindingResponse(
            id=f.id,
            scan_id=f.scan_id,
            project_id=f.project_id,
            project_name=f.project_name,
            rule_id=f.rule_id,
            severity=f.severity,
            cvss=float(f.cvss or 5.0),
            cve=f.cve,
            cwe=f.cwe,
            title=f.title,
            description=f.description,
            module=f.module,
            file_path=f.file_path,
            line_number=f.line_number,
            code_snippet=f.code_snippet,
            remediation=f.remediation,
            agent_source=f.agent_source,
            status=f.status,
            checklist_id=f.checklist_id,
            is_new_discovery=bool(f.is_new_discovery),
            created_at=f.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if f.created_at else None,
        )
        for f in findings
    ]

@router.get("/findings", response_model=List[FindingResponse])
async def list_findings(
    scan_id: Optional[str] = Query(None, description="Filter findings by Scan ID"),
    project_id: Optional[str] = Query(None, description="Filter findings by Project ID"),
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves all vulnerability findings recorded in PostgreSQL,
    optionally filtered by scan_id or project_id.
    """
    findings = await OrchestrationService.get_findings(db, scan_id=scan_id, project_id=project_id)
    return [
        FindingResponse(
            id=f.id,
            scan_id=f.scan_id,
            project_id=f.project_id,
            project_name=f.project_name,
            rule_id=f.rule_id,
            severity=f.severity,
            cvss=float(f.cvss or 5.0),
            cve=f.cve,
            cwe=f.cwe,
            title=f.title,
            description=f.description,
            module=f.module,
            file_path=f.file_path,
            line_number=f.line_number,
            code_snippet=f.code_snippet,
            remediation=f.remediation,
            agent_source=f.agent_source,
            status=f.status,
            checklist_id=f.checklist_id,
            is_new_discovery=bool(f.is_new_discovery),
            created_at=f.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if f.created_at else None,
        )
        for f in findings
    ]

@router.get("/findings/{finding_id}/suggestion")
async def get_finding_suggestion(
    finding_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves AI-guided code remediation suggestions and defensive patches for a finding.
    """
    return await OrchestrationService.get_finding_suggestion(db, finding_id)

@router.get("/scans/{scan_id}/report")
async def get_scan_report(
    scan_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves the complete Security Attestation Report for a specific scan.
    Returns the report with summary metrics, executive summary, highlights,
    and all associated vulnerability findings.
    """
    report = await OrchestrationService.get_report_by_scan_id(db, scan_id)
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Report for scan {scan_id} not found.")
    return report

@router.get("/reports")
async def list_security_reports(
    project_id: Optional[str] = Query(None, description="Filter reports by project ID"),
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves all formal Security Attestation Reports from PostgreSQL.
    """
    reports = await OrchestrationService.list_reports(db, project_id=project_id)
    return reports

@router.get("/reports/{report_id}")
async def get_security_report_by_id(
    report_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves a specific Security Attestation Report by report_id.
    """
    report = await OrchestrationService.get_report_by_id(db, report_id)
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Report {report_id} not found.")
    return report

# --- Decision Gate Endpoints ---
@router.get("/decision-gate")
async def get_all_decision_gate_dossiers_endpoint(
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves all Project Gate Dossiers computed dynamically from PostgreSQL.
    """
    return await OrchestrationService.get_all_decision_gate_dossiers(db)

@router.get("/decision-gate/{project_id}")
async def get_decision_gate_dossier_endpoint(
    project_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves the complete Decision Gate Dossier for a specific project.
    """
    return await OrchestrationService.get_decision_gate_dossier(db, project_id)

@router.post("/decision-gate/{project_id}/decision")
async def submit_decision_gate_decision_endpoint(
    project_id: str,
    payload: Dict[str, Any],
    db: AsyncSession = Depends(get_db)
):
    """
    Persists a formal CISO / SecOps Gate Decision into the PostgreSQL database.
    Executes the 4 formal scenarios (approve, exception, request_changes, reject),
    stamps a cryptographic SHA-256 seal, updates portfolio/scan/report records,
    and broadcasts real-time push telemetry.
    """
    return await OrchestrationService.submit_gate_decision(db, project_id, payload)


# --- Vulnerability Annotations & Notes Endpoints ---
@router.get("/scans/{scan_id}/annotations")
@router.get("/annotations")
async def get_annotations_endpoint(
    scan_id: Optional[str] = None,
    finding_id: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    """
    Retrieves all technical notes and triage annotations for a specific scan or finding.
    """
    return await OrchestrationService.get_annotations(db, scan_id=scan_id, finding_id=finding_id)

@router.post("/scans/{scan_id}/annotations")
@router.post("/annotations")
async def create_annotation_endpoint(
    payload: dict,
    scan_id: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    """
    Creates and persists a new vulnerability annotation in PostgreSQL.
    """
    return await OrchestrationService.create_annotation(db, payload, scan_id=scan_id)

@router.delete("/annotations/{annotation_id}")
async def delete_annotation_endpoint(
    annotation_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Deletes an existing vulnerability annotation.
    """
    return await OrchestrationService.delete_annotation(db, annotation_id)


# --- Enterprise PDF Export Endpoints (Sentinel Brand Standards) ---
@router.get("/scans/{scan_id}/pdf")
async def download_scan_pdf_endpoint(
    scan_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Generates and downloads the official Sentinel Executive Security Attestation PDF Dossier
    for a specific validation scan. Strictly conforms to Sentinel Group visual branding:
    - Sentinel #0EA5E9 brand accents and running NumberedCanvas headers/footers
    - Full execution context (Repo, branch, commit, initiator, engines)
    - Decision Gate Verdict banner (BLOCK / PASS with CVSS threshold)
    - 4 KPI Census Cards (Compliance Rating, Controls Passed, Critical Findings, Total Census)
    - Executive Project Summary and evaluation scope
    - Structured Discovered Issues ledger with CVSS, CVE/CWE, line numbers, code snippets, and SLAs
    - Cryptographic SHA-256 seal and SecOps governance sign-off
    """
    report = await OrchestrationService.get_report_by_scan_id(db, scan_id)
    scan = await OrchestrationService.get_scan_by_id(db, scan_id)
    scan_dict = serialize_scan(scan) if scan else None

    if not report and not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan record {scan_id} not found."
        )

    if not report and scan:
        report = {
            "id": scan.report_id or f"REP-{scan.id}",
            "scanId": scan.id,
            "projectName": scan.project_name,
            "projectId": scan.project_id,
            "decision": scan.decision or "PASS",
            "findings": [],
            "summaryMetrics": {
                "score": int(scan.compliance_score or 95),
                "controlsPassed": 42,
                "controlsTotal": 52,
                "criticalFindings": 0,
                "highFindings": 0,
                "mediumFindings": 0,
                "lowFindings": 0,
            }
        }

    # Lookup real project from PostgreSQL to provide real governance metadata
    target_project_id = report.get("projectId") or (scan.project_id if scan else None)
    if target_project_id:
        proj_res = await db.execute(select(Project).where(Project.id == target_project_id))
        proj = proj_res.scalars().first()
        if proj:
            report["leadArchitect"] = proj.owner
            report["securityOwner"] = proj.security_owner
            report["dataClassification"] = proj.data_classification
            report["environment"] = proj.environment
            report["criticalityTier"] = proj.criticality_tier
            report["frameworkPolicy"] = f"Sentinel Baseline {proj.criticality_tier.upper()} Policy" if proj.criticality_tier else "Sentinel Group Security Baseline v4.2"
            if not report.get("projectName"):
                report["projectName"] = proj.name

    # Ensure findings are always populated
    if not report.get("findings") and not report.get("confirmedFindings"):
        scan_findings = await OrchestrationService.get_scan_findings(db, scan_id)
        if not scan_findings and target_project_id:
            scan_findings = await OrchestrationService.get_findings(db, project_id=target_project_id)
        if scan_findings:
            formatted_f = [
                {
                    "id": f.id,
                    "ruleId": f.rule_id,
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity,
                    "cvss": float(f.cvss or 5.0),
                    "cve": f.cve,
                    "cwe": f.cwe,
                    "module": f.module,
                    "filePath": f.file_path,
                    "file_path": f.file_path,
                    "lineNumber": f.line_number,
                    "line_number": f.line_number,
                    "codeSnippet": f.code_snippet,
                    "code_snippet": f.code_snippet,
                    "remediationGuidance": f.remediation,
                    "remediation": f.remediation,
                    "status": f.status or "Confirmed",
                }
                for f in scan_findings
            ]
            report["findings"] = formatted_f
            report["confirmedFindings"] = formatted_f

    try:
        pdf_bytes = PDFGeneratorService.generate_scan_pdf(report_data=report, scan_data=scan_dict)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate Sentinel PDF dossier: {str(e)}"
        )

    now_str = datetime.now().strftime("%Y-%m-%d %H-%M-%S")
    proj_name = report.get("projectName") or (scan.project_name if scan else "Project")
    filename = f"{proj_name} compliance report {now_str}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Access-Control-Expose-Headers": "Content-Disposition",
        }
    )


@router.get("/reports/{report_id}/pdf")
async def download_report_pdf_endpoint(
    report_id: str,
    db: AsyncSession = Depends(get_db)
):
    """
    Generates and downloads the official Sentinel Executive Security Attestation PDF Dossier
    for a specific formal report ID.
    """
    report = await OrchestrationService.get_report_by_id(db, report_id)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report record {report_id} not found."
        )

    scan_id = report.get("scanId") or report.get("scan_id")
    scan_dict = None
    if scan_id:
        scan = await OrchestrationService.get_scan_by_id(db, scan_id)
        if scan:
            scan_dict = serialize_scan(scan)

    # Lookup real project from PostgreSQL to provide real governance metadata
    target_project_id = report.get("projectId") or report.get("project_id") or (scan.project_id if scan else None)
    if target_project_id:
        proj_res = await db.execute(select(Project).where(Project.id == target_project_id))
        proj = proj_res.scalars().first()
        if proj:
            report["leadArchitect"] = proj.owner
            report["securityOwner"] = proj.security_owner
            report["dataClassification"] = proj.data_classification
            report["environment"] = proj.environment
            report["criticalityTier"] = proj.criticality_tier
            report["frameworkPolicy"] = f"Sentinel Baseline {proj.criticality_tier.upper()} Policy" if proj.criticality_tier else "Sentinel Group Security Baseline v4.2"
            if not report.get("projectName"):
                report["projectName"] = proj.name

    # Ensure findings are always populated
    if not report.get("findings") and not report.get("confirmedFindings"):
        scan_findings = []
        if scan_id:
            scan_findings = await OrchestrationService.get_scan_findings(db, scan_id)
        if not scan_findings and target_project_id:
            scan_findings = await OrchestrationService.get_findings(db, project_id=target_project_id)
        if scan_findings:
            formatted_f = [
                {
                    "id": f.id,
                    "ruleId": f.rule_id,
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity,
                    "cvss": float(f.cvss or 5.0),
                    "cve": f.cve,
                    "cwe": f.cwe,
                    "module": f.module,
                    "filePath": f.file_path,
                    "file_path": f.file_path,
                    "lineNumber": f.line_number,
                    "line_number": f.line_number,
                    "codeSnippet": f.code_snippet,
                    "code_snippet": f.code_snippet,
                    "remediationGuidance": f.remediation,
                    "remediation": f.remediation,
                    "status": f.status or "Confirmed",
                }
                for f in scan_findings
            ]
            report["findings"] = formatted_f
            report["confirmedFindings"] = formatted_f

    try:
        pdf_bytes = PDFGeneratorService.generate_scan_pdf(report_data=report, scan_data=scan_dict)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate Sentinel PDF dossier: {str(e)}"
        )

    now_str = datetime.now().strftime("%Y-%m-%d %H-%M-%S")
    proj_name = report.get("projectName") or "Project"
    filename = f"{proj_name} compliance report {now_str}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Access-Control-Expose-Headers": "Content-Disposition",
        }
    )


@router.post("/reports/render-pdf")
async def render_pdf_from_payload_endpoint(
    report_payload: Dict[str, Any],
    db: AsyncSession = Depends(get_db)
):
    """
    Accepts arbitrary or in-flight report payloads and returns the compiled
    Sentinel Brand Standard PDF binary dossier.
    """
    # If findings are empty in payload, try populating from database
    if not report_payload.get("findings") and not report_payload.get("confirmedFindings"):
        scan_id = report_payload.get("scanId") or report_payload.get("scan_id")
        project_id = report_payload.get("projectId") or report_payload.get("project_id")
        scan_findings = []
        if scan_id:
            scan_findings = await OrchestrationService.get_scan_findings(db, scan_id)
        if not scan_findings and project_id:
            scan_findings = await OrchestrationService.get_findings(db, project_id=project_id)
        if scan_findings:
            formatted_f = [
                {
                    "id": f.id,
                    "ruleId": f.rule_id,
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity,
                    "cvss": float(f.cvss or 5.0),
                    "cve": f.cve,
                    "cwe": f.cwe,
                    "module": f.module,
                    "filePath": f.file_path,
                    "file_path": f.file_path,
                    "lineNumber": f.line_number,
                    "line_number": f.line_number,
                    "codeSnippet": f.code_snippet,
                    "code_snippet": f.code_snippet,
                    "remediationGuidance": f.remediation,
                    "remediation": f.remediation,
                    "status": f.status or "Confirmed",
                }
                for f in scan_findings
            ]
            report_payload["findings"] = formatted_f
            report_payload["confirmedFindings"] = formatted_f

    try:
        pdf_bytes = PDFGeneratorService.generate_scan_pdf(report_data=report_payload)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to render Sentinel PDF dossier: {str(e)}"
        )

    now_str = datetime.now().strftime("%Y-%m-%d %H-%M-%S")
    proj_name = report_payload.get("projectName") or "Project"
    filename = f"{proj_name} compliance report {now_str}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Access-Control-Expose-Headers": "Content-Disposition",
        }
    )



