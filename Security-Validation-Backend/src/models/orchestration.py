from sqlalchemy import Column, String, Integer, Float, Boolean, DateTime, JSON, ForeignKey, func
from src.database import Base
import uuid

def generate_scan_id():
    return f"SCAN-2026-{uuid.uuid4().hex[:6].upper()}"

def generate_report_id():
    return f"REP-{uuid.uuid4().hex[:8].upper()}"

class Scan(Base):
    """
    SQLAlchemy Model representing a Security Validation Scan in Sentinel.
    Mirrors the frontend ScanRecord domain structure with pure database persistence.
    """
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=generate_scan_id)
    project_id = Column(String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    project_name = Column(String, nullable=False, index=True)
    report_id = Column(String, nullable=False, default=generate_report_id)
    profile = Column(String, nullable=False, default="Standard AST Gate")
    is_nightly = Column(Boolean, nullable=False, default=False)
    is_latest = Column(Boolean, nullable=False, default=True)
    status = Column(String, nullable=False, default="Completed") # Completed, Running, Failed, Cancelled
    progress = Column(Integer, nullable=False, default=100)
    started_time = Column(String, nullable=False)
    duration = Column(String, nullable=False, default="12s elapsed")
    
    # Execution Context (branch, commit, initiator, pipeline, repo_url)
    source_context = Column(JSON, nullable=False, default=dict)
    
    # Active Engines (e.g. ['SAST', 'DAST', 'SCA', 'SECRETS', 'IAC'])
    engines = Column(JSON, nullable=False, default=list)
    
    # Findings Breakdown ({critical: 0, high: 1, medium: 2, low: 4})
    findings_breakdown = Column(JSON, nullable=False, default=dict)
    
    # Compliance & Decision Gate metrics
    pci_score = Column(String, nullable=False, default="96.0% Validated")
    decision = Column(String, nullable=False, default="PASS") # PASS, BLOCK, WARNING, NEEDS_REVIEW
    compliance_score = Column(Float, nullable=False, default=96.0)
    gate_threshold = Column(Float, nullable=False, default=7.0)
    
    # Full 5-Section Final Attestation Report
    final_report = Column(JSON, nullable=False, default=dict)
    error_reason = Column(String, nullable=True)

    # Timestamps
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


class SecurityReportModel(Base):
    """
    SQLAlchemy Model representing the formal Security Attestation Report dossier.
    """
    __tablename__ = "security_reports"

    id = Column(String, primary_key=True, default=generate_report_id)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=True, index=True)
    project_id = Column(String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    project_name = Column(String, nullable=False)
    title = Column(String, nullable=False)
    description = Column(String, nullable=False, default="")
    category = Column(String, nullable=False, default="TECHNICAL_AST")
    category_label = Column(String, nullable=False, default="Technical AST & Pentests")
    framework = Column(String, nullable=False, default="PCI-DSS v4.0 & OWASP Top 10:2025")
    format = Column(String, nullable=False, default="PDF")
    file_size = Column(String, nullable=False, default="3.6 MB")
    classification = Column(String, nullable=False, default="RESTRICTED")
    generated_by = Column(String, nullable=False, default="Sentinel SecOps Harness")
    generated_role = Column(String, nullable=False, default="Autonomous Security Gatekeeper")
    generated_date = Column(String, nullable=False)
    sha256_digest = Column(String, nullable=False)
    status = Column(String, nullable=False, default="VERIFIED")
    summary_metrics = Column(JSON, nullable=False, default=dict)
    executive_summary = Column(String, nullable=False, default="")
    highlights = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AnnotationModel(Base):
    """
    SQLAlchemy Model representing technical annotations and reviewer triage notes
    attached to specific vulnerability findings.
    """
    __tablename__ = "vulnerability_annotations"

    id = Column(String, primary_key=True)
    finding_id = Column(String, nullable=False, index=True)
    scan_id = Column(String, nullable=False, index=True)
    author_name = Column(String, nullable=False)
    author_role = Column(String, nullable=False)
    author_avatar = Column(String, nullable=True)
    timestamp = Column(String, nullable=False)
    status_label = Column(String, nullable=False)
    rich_text = Column(String, nullable=False)
    tag = Column(String, nullable=True, default="REMEDIATION")
    comment = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class GateDecision(Base):
    """
    SQLAlchemy Model representing formal CISO/SecOps Decision Gate authorizations.
    Persists cryptographic signoffs, risk waivers, change requests, and pipeline blocks.
    """
    __tablename__ = "gate_decisions"

    id = Column(String, primary_key=True)
    project_id = Column(String, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    report_id = Column(String, nullable=True, index=True)
    decision = Column(String, nullable=False) # 'approve', 'exception', 'request_changes', 'reject'
    status = Column(String, nullable=False)   # 'Approved', 'Risk Accepted', 'Changes Requested', 'Rejected'
    justification = Column(String, nullable=False)
    risk_expiration = Column(String, nullable=True)
    auto_broadcast = Column(Boolean, nullable=False, default=True)
    actor_name = Column(String, nullable=False)
    actor_role = Column(String, nullable=False)
    actor_avatar = Column(String, nullable=True, default="SA")
    actor_avatar_bg = Column(String, nullable=True, default="bg-primary text-on-primary")
    sha256_digest = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


