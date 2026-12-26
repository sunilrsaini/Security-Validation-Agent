from sqlalchemy import Column, String, Float, Boolean, JSON, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from src.database import Base
import uuid
from datetime import datetime, timezone

def generate_uuid():
    return str(uuid.uuid4())

class ComplianceModule(Base):
    """
    SQLAlchemy Model representing a Security Module or Agent Domain.
    """
    __tablename__ = "compliance_modules"

    id = Column(String, primary_key=True, default=generate_uuid)
    code = Column(String, index=True, nullable=True)
    name = Column(String, index=True, nullable=False)
    scanner_engine = Column(String, nullable=True)
    category = Column(String, nullable=True)
    description = Column(String, nullable=True)
    tags = Column(JSON, default=list)
    is_active = Column(Boolean, default=True)
    
    # Relationship to Checklists
    checklists = relationship("Checklist", back_populates="module")

class Checklist(Base):
    """
    SQLAlchemy Model representing a security checklist tied to an agent and module.
    Persists checklist items across sast_agent, sca_agent, dast_agent, secrets_agent, iac_agent, and delta_gate_agent.
    """
    __tablename__ = "checklists"

    id = Column(String, primary_key=True, default=generate_uuid)
    code = Column(String, index=True, nullable=False)
    title = Column(String, nullable=False)
    agent_name = Column(String, index=True, nullable=False) # sast_agent, sca_agent, dast_agent, secrets_agent, iac_agent, delta_gate_agent
    project_name = Column(String, index=True, nullable=True, default="All Projects")
    project_id = Column(String, index=True, nullable=True)
    category = Column(String, nullable=False)
    module_id = Column(String, ForeignKey("compliance_modules.id", ondelete="SET NULL"), nullable=True)
    module_name = Column(String, nullable=True)
    severity = Column(String, nullable=False, default="HIGH") # CRITICAL, HIGH, MEDIUM, LOW
    enforcement = Column(String, nullable=False, default="BLOCKING") # BLOCKING, WARNING, INFORMATIONAL
    compliance_framework = Column(String, nullable=False, default="OWASP Top 10:2025")
    standard_ref = Column(String, nullable=True)
    description = Column(String, nullable=True)
    purpose = Column(String, nullable=True)
    risk_addressed = Column(String, nullable=True)
    required_evidence = Column(String, nullable=True)
    default_selected = Column(Boolean, default=True)
    selected = Column(Boolean, default=True)
    owner_policy_source = Column(String, nullable=True)
    status = Column(String, default="ACTIVE") # ACTIVE, DRAFT, DEPRECATED
    sla_days = Column(Float, default=1.0)
    author = Column(String, default="Sentinel SecOps")
    version = Column(String, default="v1.0.0")
    applicable_scope = Column(String, nullable=True)
    applicable_project_type_ids = Column(JSON, default=list)
    controls = Column(JSON, default=list)
    items = Column(JSON, default=list)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))
    
    module = relationship("ComplianceModule", back_populates="checklists")


class SecurityRule(Base):
    """
    SQLAlchemy Model representing a security scanning rule stored in the database.
    Used dynamically by SAST, SCA, DAST, SECRETS, and IAC scanner blades.
    """
    __tablename__ = "security_rules"

    id = Column(String, primary_key=True, default=generate_uuid)
    rule_id = Column(String, index=True, nullable=False, unique=True)
    module_type = Column(String, index=True, nullable=False) # SAST, SCA, DAST, SECRETS, IAC
    title = Column(String, nullable=False)
    description = Column(String, nullable=False)
    severity = Column(String, nullable=False, default="MEDIUM") # CRITICAL, HIGH, MEDIUM, LOW
    cvss = Column(Float, nullable=False, default=5.0)
    cve = Column(String, nullable=True)
    cwe = Column(String, nullable=True)
    patterns = Column(JSON, default=list) # List of regex patterns or check criteria
    remediation_guidance = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ComplianceControl(Base):
    """
    SQLAlchemy Model representing a regulatory compliance control checkpoint.
    """
    __tablename__ = "compliance_controls"

    id = Column(String, primary_key=True)
    framework = Column(String, index=True, nullable=False)
    domain = Column(String, nullable=False)
    requirement = Column(String, nullable=False)
    scanner_binding = Column(String, nullable=True)
    method = Column(String, default="AUTOMATED")
    project_id = Column(String, index=True, nullable=False)
    project_name = Column(String, nullable=False)
    status = Column(String, default="COMPLIANT")
    evidence_telemetry = Column(String, nullable=True)
    last_evaluated = Column(String, default="Just now")
    remediation_action = Column(String, nullable=True)


class SecurityEngineConfig(Base):
    """
    Master configuration table for all Automated Security Validation Engines.
    Defines how each engine scans code, evaluates risk, discovers vulnerabilities,
    leverages web threat intelligence, and executes LLM triage prompts.
    """
    __tablename__ = "security_engines_config"

    id = Column(String, primary_key=True) # e.g. "sast", "sca", "dast", "secrets", "iac"
    name = Column(String, nullable=False)
    display_title = Column(String, nullable=False) # e.g. "Static Application Security Testing (SAST Core)"
    tool_engine = Column(String, nullable=False) # e.g. "Semgrep Enterprise AST + SonarQube"
    category = Column(String, nullable=False) # e.g. "CODE_ANALYSIS", "SUPPLY_CHAIN"
    description = Column(String, nullable=False)
    
    # Detailed Execution & Evaluation Specs
    scan_methodology = Column(String, nullable=False) # How it scans the code
    evaluation_criteria = Column(String, nullable=False) # How it evaluates issues & false positives
    vulnerability_detection_vectors = Column(JSON, default=list) # List of threat vectors (SQLi, IDOR, etc.)
    live_web_threat_intel_strategy = Column(String, nullable=False) # How it queries OSV/NVD/Web for live CVEs
    system_prompt = Column(String, nullable=False) # LLM System Prompt used for reasoning & triage
    user_prompt = Column(String, nullable=True) # Optional LLM User/Synthesis prompt template
    checklist_categories = Column(JSON, default=list) # Audit checklist categories
    
    # Defaults and Architecture Bindings
    default_enabled = Column(Boolean, default=True)
    applicable_domains = Column(JSON, default=list) # Which domains trigger this engine
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


