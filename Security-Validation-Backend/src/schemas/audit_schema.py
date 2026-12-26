"""
Sentinel Security Audit Architecture Schemas
Implements the 3-verdict data model, adversarial verifier data structures,
and strict enterprise governance rules prohibiting severity on unproven findings.
"""

from enum import Enum
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
from pydantic import BaseModel, Field, field_validator, model_validator


class FindingVerdict(str, Enum):
    """The 3-Verdict Governance Model in Sentinel Security Audit."""
    CONFIRMED = "CONFIRMED"
    NEEDS_VALIDATION = "NEEDS_VALIDATION"
    REJECTED = "REJECTED"


class ReachabilityLevel(str, Enum):
    """Reachability taxonomy for candidate vulnerabilities."""
    DIRECT_EXTERNAL = "DIRECT_EXTERNAL"
    INTERNAL_ONLY = "INTERNAL_ONLY"
    THEORETICAL = "THEORETICAL"
    UNREACHABLE = "UNREACHABLE"


class AdversarialVerificationResult(BaseModel):
    """
    Output of the Sentinel Fresh Verifier sub-agent after attempting
    adversarial falsification on a single candidate finding.
    """
    verdict: FindingVerdict = FindingVerdict.NEEDS_VALIDATION
    reason: Optional[str] = Field(
        default=None,
        description="Justification for why finding was confirmed, rejected, or needs runtime proof."
    )
    proof_of_exploit: Optional[str] = Field(
        default=None,
        description="Step-by-step trace or curl command demonstrating reachability if CONFIRMED."
    )
    unresolved_fact: Optional[str] = Field(
        default=None,
        description="Missing runtime condition or environment dependency if NEEDS_VALIDATION."
    )
    reachability: ReachabilityLevel = ReachabilityLevel.THEORETICAL
    is_poc_verified: bool = False
    rejection_reason: Optional[str] = None


class AuditedFinding(BaseModel):
    """
    Normalized finding adhering to the Sentinel 3-verdict governance.
    Enforces that unconfirmed findings CANNOT carry an actionable severity.
    """
    id: Optional[str] = None
    ruleId: str
    title: str
    description: Optional[str] = None
    filePath: str
    lineNumber: Optional[int] = 1
    codeSnippet: Optional[str] = None
    agentSource: str = "sast_agent"
    
    # 3-Verdict Governance
    verdict: FindingVerdict = FindingVerdict.NEEDS_VALIDATION
    reachability: ReachabilityLevel = ReachabilityLevel.THEORETICAL
    is_poc_verified: bool = False
    
    # Severity is only permitted on CONFIRMED findings; otherwise UNASSIGNED
    severity: str = "UNASSIGNED"
    rejection_reason: Optional[str] = None
    proof_of_exploit: Optional[str] = None
    unresolved_fact: Optional[str] = None

    @model_validator(mode="after")
    def enforce_severity_governance(self) -> "AuditedFinding":
        """
        Sentinel Strict Governance Rule:
        Absolute prohibition against assigning severity to unproven findings.
        If verdict is not CONFIRMED, severity MUST be coerced to UNASSIGNED.
        """
        if self.verdict != FindingVerdict.CONFIRMED:
            if self.severity not in ("UNASSIGNED", "NONE", "", None):
                # Reset to UNASSIGNED to defuse false-positive release blockers
                self.severity = "UNASSIGNED"
            self.is_poc_verified = False
        else:
            self.is_poc_verified = True
            if self.severity in ("UNASSIGNED", "NONE", "", None):
                self.severity = "MEDIUM"
        return self


class AuditDossierSummary(BaseModel):
    """
    Executive summary model representing final attestation results.
    """
    scan_id: Optional[str] = None
    repo_url: str
    branch: str = "main"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    gate_verdict: str = "PASS"  # PASS, FAIL, CONDITIONAL_APPROVAL
    gate_threshold: float = 7.0
    confirmed_count: int = 0
    needs_validation_count: int = 0
    rejected_count: int = 0
    total_candidates: int = 0
    coverage_score: float = 100.0
    critical_confirmed: int = 0
    high_confirmed: int = 0
    medium_confirmed: int = 0
    low_confirmed: int = 0

