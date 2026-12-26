"""
End-to-End Integration Test for Sentinel Autonomous Security Audit Architecture.
Tests the complete 6-Phase Pipeline flow:
Preflight Reconnaissance (Coverage Ledger) -> PoC Adversarial Verification (Fresh Verifier Protocol)
-> Delta Gate Attestation & Tri-Dossier Generation.
"""

import os
import tempfile
import json
import pytest
from src.ai_engine.agents.preflight.node import preflight_node
from src.ai_engine.agents.poc_verifier_agent.node import poc_verifier_node
from src.ai_engine.agents.delta_gate_agent.node import delta_gate_node
from src.ai_engine.state import ValidationState


@pytest.mark.asyncio
async def test_full_security_audit_pipeline_e2e():
    """
    Executes an end-to-end audit run on a simulated workspace:
    1. Preflight analyzes entrypoints and writes coverage-ledger.json
    2. Simulated hunter blades generate candidate findings
    3. PoC Verifier applies Fresh Verifier Protocol:
       - Confirms genuine unparameterized SQLi
       - Defuses test mock credentials (REJECTED)
       - Queues ambiguous candidates for audit (NEEDS_VALIDATION)
    4. Delta Gate assesses ONLY confirmed findings:
       - Evaluates CVSS gate threshold
       - Generates cryptographic seal
       - Emits REPORT.md, FINDINGS-DETAIL.md, and NEEDS-VALIDATION.md
    """
    with tempfile.TemporaryDirectory() as workspace:
        # Step 1: Set up mock workspace code
        api_file = os.path.join(workspace, "api.py")
        with open(api_file, "w", encoding="utf-8") as f:
            f.write(
                'from fastapi import FastAPI\n'
                'app = FastAPI()\n\n'
                '@app.get("/api/v1/users")\n'
                'def get_users(name: str):\n'
                '    # Raw SQL interpolation vulnerability\n'
                '    cursor.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n\n'
                '@app.post("/api/v1/auth/token")\n'
                'def get_token():\n'
                '    return {"token": "dummy_secret_changeme"}\n'
            )

        with open(os.path.join(workspace, "requirements.txt"), "w") as f:
            f.write("fastapi\nuvicorn\n")

        # Step 2: Run Preflight Node
        initial_state: ValidationState = {
            "repo_url": "https://gitlab.example.com/secops/demo-service.git",
            "branch": "main",
            "workspace_path": workspace,
            "gate_threshold": 7.0,
        }

        preflight_out = await preflight_node(initial_state)
        assert "coverage_ledger" in preflight_out
        ledger = preflight_out["coverage_ledger"]
        assert ledger["framework"] == "FastAPI"
        assert len(ledger["entrypoints"]) == 2
        assert os.path.isfile(os.path.join(workspace, "coverage-ledger.json"))

        # Step 3: Simulate Candidate Findings from Hunter Blades
        candidate_findings = [
            # Candidate 1: Real SQL Injection -> Should be CONFIRMED
            {
                "ruleId": "SAST-SQLI-001",
                "title": "SQL Injection in User Search",
                "filePath": "api.py",
                "lineNumber": 6,
                "severity": "CRITICAL",
                "cvss": 9.5,
                "codeSnippet": 'cursor.execute(f"SELECT * FROM users WHERE name = \'{name}\'")',
                "agentSource": "sast_agent",
            },
            # Candidate 2: Dummy secret -> Should be REJECTED
            {
                "ruleId": "SECRET-API-KEY",
                "title": "Hardcoded Token in Auth Route",
                "filePath": "api.py",
                "lineNumber": 10,
                "severity": "HIGH",
                "cvss": 7.8,
                "codeSnippet": 'return {"token": "dummy_secret_changeme"}',
                "agentSource": "secrets_agent",
            },
            # Candidate 3: Ambiguous info disclosure -> Should be NEEDS_VALIDATION
            {
                "ruleId": "INFO-LEAK",
                "title": "Generic Header Exposure",
                "filePath": "api.py",
                "lineNumber": 4,
                "severity": "LOW",
                "cvss": 3.1,
                "codeSnippet": "@app.get('/api/v1/users')",
                "agentSource": "dast_agent",
            },
        ]

        state_after_hunters: ValidationState = {
            **initial_state,
            **preflight_out,
            "findings": candidate_findings,
        }

        # Step 4: Run PoC Verifier Node (Fresh Verifier Protocol)
        verifier_out = await poc_verifier_node(state_after_hunters)

        assert len(verifier_out["confirmed_findings"]) == 1
        assert verifier_out["confirmed_findings"][0]["ruleId"] == "SAST-SQLI-001"
        assert verifier_out["confirmed_findings"][0]["is_poc_verified"] is True
        assert verifier_out["confirmed_findings"][0]["verdict"] == "CONFIRMED"

        assert len(verifier_out["rejected_findings"]) == 1
        assert verifier_out["rejected_findings"][0]["ruleId"] == "SECRET-API-KEY"
        assert verifier_out["rejected_findings"][0]["severity"] == "UNASSIGNED"

        assert len(verifier_out["needs_validation_findings"]) == 1
        assert verifier_out["needs_validation_findings"][0]["severity"] == "UNASSIGNED"

        # Step 5: Run Delta Gate Node (3-Verdict Gate Evaluation & Tri-Dossier Attestation)
        state_before_gate: ValidationState = {
            **state_after_hunters,
            **verifier_out,
        }

        gate_out = await delta_gate_node(state_before_gate)

        # Gate Evaluation Checks
        # Critical SQLi was confirmed -> PIPELINE_BLOCKED
        assert gate_out["final_decision"] == "BLOCK"
        report = gate_out["final_report"]
        assert report["decisionLabel"] == "PIPELINE_BLOCKED"
        assert report["summaryMetrics"]["criticalFindings"] == 1
        assert report["summaryMetrics"]["totalConfirmed"] == 1
        assert report["summaryMetrics"]["totalNeedingVerification"] == 1
        assert report["summaryMetrics"]["totalRejectedOrDuplicate"] == 1

        # Check Tri-Dossier Written to Disk
        output_dir = os.path.join(workspace, "audit-output")
        assert os.path.isfile(os.path.join(output_dir, "REPORT.md"))
        assert os.path.isfile(os.path.join(output_dir, "FINDINGS-DETAIL.md"))
        assert os.path.isfile(os.path.join(output_dir, "NEEDS-VALIDATION.md"))

        with open(os.path.join(output_dir, "REPORT.md"), "r", encoding="utf-8") as f:
            report_text = f.read()
            assert "Sentinel Security Audit: Executive Attestation Dossier" in report_text
            assert "FastAPI" in report_text

