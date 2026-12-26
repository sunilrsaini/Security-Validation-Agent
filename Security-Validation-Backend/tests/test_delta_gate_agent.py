"""
Unit Tests for Sentinel Delta Gate Agent (Phase 4).
Validates Sentinel 3-Verdict Governance: Only CONFIRMED findings block CI/CD gates,
unvalidated candidates apply zero penalty, and Tri-Dossier reports are generated.
"""

import os
import tempfile
import pytest
from src.ai_engine.agents.delta_gate_agent.node import (
    delta_gate_node,
    build_report_md,
    build_findings_detail_md,
    build_needs_validation_md,
)
from src.ai_engine.state import ValidationState


@pytest.mark.asyncio
async def test_delta_gate_passes_when_unconfirmed_findings_present():
    """
    Strict 3-Verdict Governance:
    Even if raw scanners produced theoretical findings, if they are NEEDS_VALIDATION
    or REJECTED, they MUST NOT fail the build gate or penalize compliance score.
    """
    state: ValidationState = {
        "repo_url": "https://github.com/org/payment-service",
        "branch": "main",
        "gate_threshold": 7.0,
        "confirmed_findings": [],
        "needs_validation_findings": [
            {
                "ruleId": "SCA-CVE-2023-100",
                "title": "Theoretical Vulnerability in transitive dep",
                "filePath": "requirements.txt",
                "severity": "UNASSIGNED",
                "verdict": "NEEDS_VALIDATION",
                "unresolved_fact": "Module not imported in production entrypoints",
            },
            {
                "ruleId": "SAST-WEAK-HASH",
                "title": "MD5 used in non-security context",
                "filePath": "src/cache_key.py",
                "severity": "UNASSIGNED",
                "verdict": "NEEDS_VALIDATION",
                "unresolved_fact": "Used for cache key generation only",
            },
        ],
        "rejected_findings": [
            {
                "ruleId": "SECRET-MOCK",
                "title": "Mock API key",
                "filePath": "tests/test_client.py",
                "severity": "UNASSIGNED",
                "verdict": "REJECTED",
                "rejection_reason": "Test mock fixture",
            }
        ],
        "findings": [],
    }

    result = await delta_gate_node(state)

    assert result["final_decision"] == "PASS"
    assert result["compliance_score"] == 100.0
    report = result["final_report"]
    assert report["decisionLabel"] == "PASSED_STRICT"
    assert report["summaryMetrics"]["totalConfirmed"] == 0
    assert report["summaryMetrics"]["totalNeedingVerification"] == 2
    assert report["summaryMetrics"]["totalRejectedOrDuplicate"] == 1


@pytest.mark.asyncio
async def test_delta_gate_blocks_on_confirmed_critical_vulnerability():
    """
    Confirmed critical vulnerability MUST fail the release gate (PIPELINE_BLOCKED).
    """
    state: ValidationState = {
        "repo_url": "https://github.com/org/auth-service",
        "branch": "main",
        "gate_threshold": 7.0,
        "confirmed_findings": [
            {
                "ruleId": "SAST-SQLI-001",
                "title": "Confirmed SQL Injection in auth controller",
                "filePath": "src/api/login.py",
                "lineNumber": 35,
                "severity": "CRITICAL",
                "cvss": 9.8,
                "verdict": "CONFIRMED",
                "proof_of_exploit": "Direct string interpolation into raw cursor.execute() without bound params.",
                "reachability": "DIRECT_EXTERNAL",
                "is_poc_verified": True,
            }
        ],
        "needs_validation_findings": [],
        "rejected_findings": [],
        "findings": [],
    }

    result = await delta_gate_node(state)

    assert result["final_decision"] == "BLOCK"
    report = result["final_report"]
    assert report["decisionLabel"] == "PIPELINE_BLOCKED"
    assert report["summaryMetrics"]["criticalFindings"] == 1
    assert result["compliance_score"] <= 40.0
    assert len(report["sha256Digest"]) == 64


@pytest.mark.asyncio
async def test_delta_gate_writes_tri_dossier_to_workspace():
    """
    Validates that delta_gate_node writes REPORT.md, FINDINGS-DETAIL.md,
    and NEEDS-VALIDATION.md into the workspace audit-output folder.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        state: ValidationState = {
            "repo_url": "https://github.com/org/ecommerce-api",
            "branch": "release/v2.4",
            "workspace_path": tmpdir,
            "gate_threshold": 7.0,
            "coverage_ledger": {
                "framework": "FastAPI",
                "entrypoints": [{"path": "/api/checkout"}],
                "trust_boundaries": [{"name": "Public Ingress"}],
                "summary": {"coverage_percent": 100.0},
            },
            "confirmed_findings": [
                {
                    "ruleId": "AUTH-001",
                    "title": "Missing JWT signature check",
                    "filePath": "src/auth/jwt.py",
                    "lineNumber": 20,
                    "severity": "HIGH",
                    "verdict": "CONFIRMED",
                    "proof_of_exploit": "Token decoded with verify=False",
                    "codeSnippet": "jwt.decode(token, options={'verify_signature': False})",
                }
            ],
            "needs_validation_findings": [
                {
                    "ruleId": "CORS-001",
                    "title": "CORS Allow All",
                    "filePath": "src/main.py",
                    "lineNumber": 15,
                    "severity": "UNASSIGNED",
                    "verdict": "NEEDS_VALIDATION",
                    "unresolved_fact": "Requires verification of reverse proxy origin header filtering.",
                }
            ],
            "rejected_findings": [],
            "findings": [],
        }

        result = await delta_gate_node(state)

        output_dir = os.path.join(tmpdir, "audit-output")
        assert os.path.isdir(output_dir)

        report_file = os.path.join(output_dir, "REPORT.md")
        findings_file = os.path.join(output_dir, "FINDINGS-DETAIL.md")
        validation_file = os.path.join(output_dir, "NEEDS-VALIDATION.md")

        assert os.path.isfile(report_file)
        assert os.path.isfile(findings_file)
        assert os.path.isfile(validation_file)

        with open(report_file, "r", encoding="utf-8") as f:
            report_text = f.read()
            assert "Sentinel Security Audit: Executive Attestation Dossier" in report_text
            assert "CONFIRMED (Exploit Path Verified)" in report_text

        with open(findings_file, "r", encoding="utf-8") as f:
            findings_text = f.read()
            assert "Missing JWT signature check" in findings_text
            assert "jwt.decode(token" in findings_text

        with open(validation_file, "r", encoding="utf-8") as f:
            validation_text = f.read()
            assert "CORS Allow All" in validation_text
            assert "reverse proxy origin header" in validation_text

