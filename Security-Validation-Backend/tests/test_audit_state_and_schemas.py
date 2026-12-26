"""
Unit Tests for Sentinel Security Audit Schemas and State Extensions (Phase 1).
Validates 3-verdict governance, severity stripping on unproven candidates,
coverage ledger calculations, and LangGraph ValidationState compatibility.
"""

import pytest
from src.schemas.audit_schema import (
    FindingVerdict,
    ReachabilityLevel,
    AdversarialVerificationResult,
    AuditedFinding,
    AuditDossierSummary,
)
from src.schemas.coverage_ledger_schema import (
    CoverageLedger,
    EntrypointLedgerItem,
    ComponentLedgerItem,
    TrustBoundaryItem,
)
from src.ai_engine.state import ValidationState, merge_findings


def test_audited_finding_severity_governance_on_unconfirmed():
    """
    Strict Sentinel rule: If verdict is NOT confirmed (NEEDS_VALIDATION or REJECTED),
    severity MUST be coerced to UNASSIGNED and is_poc_verified must be False.
    """
    # Attempting to assign CRITICAL to an unverified candidate
    finding = AuditedFinding(
        ruleId="SAST-SQLI-001",
        title="Potential SQL Injection",
        filePath="app/api/users.py",
        agentSource="sast_agent",
        verdict=FindingVerdict.NEEDS_VALIDATION,
        severity="CRITICAL",
        is_poc_verified=True,
    )
    assert finding.verdict == FindingVerdict.NEEDS_VALIDATION
    assert finding.severity == "UNASSIGNED", "Severity must be coerced to UNASSIGNED for unproven findings"
    assert finding.is_poc_verified is False, "is_poc_verified must be False for unproven findings"

    # Testing REJECTED candidate
    rejected_finding = AuditedFinding(
        ruleId="SECRET-001",
        title="Hardcoded API Key",
        filePath="tests/mocks.py",
        agentSource="secrets_agent",
        verdict=FindingVerdict.REJECTED,
        severity="HIGH",
        rejection_reason="Test mock credential",
    )
    assert rejected_finding.severity == "UNASSIGNED"
    assert rejected_finding.is_poc_verified is False
    assert rejected_finding.rejection_reason == "Test mock credential"


def test_audited_finding_confirmed_retains_severity():
    """
    Confirmed findings retain their severity and mark is_poc_verified = True.
    """
    confirmed = AuditedFinding(
        ruleId="SAST-SQLI-001",
        title="Confirmed SQL Injection",
        filePath="app/api/v1/auth.py",
        agentSource="sast_agent",
        verdict=FindingVerdict.CONFIRMED,
        severity="CRITICAL",
        proof_of_exploit="curl -X POST /api/v1/auth -d 'user=admin' -- ' OR 1=1'",
    )
    assert confirmed.verdict == FindingVerdict.CONFIRMED
    assert confirmed.severity == "CRITICAL"
    assert confirmed.is_poc_verified is True
    assert confirmed.proof_of_exploit is not None


def test_coverage_ledger_summary_calculation():
    """
    Validates CoverageLedger metrics calculation across entrypoints and components.
    """
    ledger = CoverageLedger(
        repository="https://github.com/org/sentinel-demo",
        branch="main",
        framework="FastAPI",
        entrypoints=[
            EntrypointLedgerItem(method="GET", path="/api/health", handler="health_check", file_path="app.py", inspected=True),
            EntrypointLedgerItem(method="POST", path="/api/login", handler="login_user", file_path="auth.py", inspected=True),
            EntrypointLedgerItem(method="GET", path="/api/admin/users", handler="get_users", file_path="admin.py", inspected=False),
            EntrypointLedgerItem(method="DELETE", path="/api/admin/purge", handler="purge_db", file_path="admin.py", inspected=False),
        ],
        components=[
            ComponentLedgerItem(name="auth_service", path="services/auth.py", status="INSPECTED"),
            ComponentLedgerItem(name="admin_service", path="services/admin.py", status="PENDING"),
        ],
        trust_boundaries=[
            TrustBoundaryItem(name="Public Ingress", ingress_points=["/api/health", "/api/login"]),
            TrustBoundaryItem(name="Admin Enclave", ingress_points=["/api/admin/users", "/api/admin/purge"]),
        ]
    )

    ledger.calculate_summary()
    summary = ledger.summary

    assert summary.total_entrypoints == 4
    assert summary.inspected_entrypoints == 2
    assert summary.coverage_percent == 50.0
    assert "/api/admin/users" in summary.uninspected_scope
    assert "/api/admin/purge" in summary.uninspected_scope
    assert "services/admin.py" in summary.uninspected_scope


def test_merge_findings_reducer_preserves_audit_verdict():
    """
    Ensures LangGraph findings reducer properly updates and preserves 3-verdict metadata.
    """
    initial_findings = [
        {
            "ruleId": "SAST-001",
            "filePath": "main.py",
            "lineNumber": 10,
            "title": "Raw SQL concatenation",
            "severity": "HIGH",
            "verdict": "NEEDS_VALIDATION",
        }
    ]

    verified_update = [
        {
            "ruleId": "SAST-001",
            "filePath": "main.py",
            "lineNumber": 10,
            "title": "Raw SQL concatenation",
            "verdict": "CONFIRMED",
            "proof_of_exploit": "SQL query concatenation validated against unsanitized req parameter",
            "is_poc_verified": True,
            "reachability": "DIRECT_EXTERNAL",
        }
    ]

    merged = merge_findings(initial_findings, verified_update)
    assert len(merged) == 1
    item = merged[0]
    assert item["verdict"] == "CONFIRMED"
    assert item["is_poc_verified"] is True
    assert item["reachability"] == "DIRECT_EXTERNAL"
    assert "proof_of_exploit" in item

