"""
Unit Tests for Sentinel Fresh Verifier Protocol & poc_verifier_agent (Phase 2).
Validates adversarial falsification, dummy credential rejection, ORM defense recognition,
severity suppression on unconfirmed items, and LangGraph node partitioning.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock
from src.ai_engine.agents.poc_verifier_agent.node import (
    verify_single_candidate,
    poc_verifier_node,
)
from src.ai_engine.state import ValidationState


@pytest.mark.asyncio
async def test_verify_single_candidate_rejects_dummy_secret():
    """
    Candidate secrets containing dummy placeholders or mock tokens must be REJECTED.
    """
    candidate = {
        "ruleId": "SECRET-API-KEY",
        "title": "Hardcoded AWS Key",
        "filePath": "config/settings.py",
        "codeSnippet": "AWS_SECRET = 'dummy_placeholder_changeme_12345'",
        "severity": "CRITICAL",
    }
    result = await verify_single_candidate(candidate)

    assert result["verdict"] == "REJECTED"
    assert result["is_poc_verified"] is False
    assert result["severity"] == "UNASSIGNED"
    assert "dummy placeholder" in result["rejection_reason"].lower()


@pytest.mark.asyncio
async def test_verify_single_candidate_rejects_orm_guarded_sql():
    """
    Candidate SQL injection guarded by ORM parameterization or prepared statement must be REJECTED.
    """
    candidate = {
        "ruleId": "SAST-SQLI-001",
        "title": "SQL Injection in User Query",
        "filePath": "src/services/user_service.py",
        "codeSnippet": "query = session.query(User).filter(User.id == user_id).all()",
        "severity": "HIGH",
    }
    result = await verify_single_candidate(candidate)

    assert result["verdict"] == "REJECTED"
    assert result["is_poc_verified"] is False
    assert result["severity"] == "UNASSIGNED"
    assert "parameterization" in result["rejection_reason"].lower() or "orm" in result["rejection_reason"].lower()


@pytest.mark.asyncio
async def test_verify_single_candidate_confirms_unmitigated_sql():
    """
    Direct string interpolation into SQL sink without parameterization must be CONFIRMED.
    """
    candidate = {
        "ruleId": "SAST-SQLI-001",
        "title": "Raw SQL Concatenation",
        "filePath": "src/api/search.py",
        "lineNumber": 42,
        "codeSnippet": 'cursor.execute(f"SELECT * FROM users WHERE name = \'{request.query_params[\"name\"]}\'")',
        "severity": "CRITICAL",
    }
    result = await verify_single_candidate(candidate)

    assert result["verdict"] == "CONFIRMED"
    assert result["is_poc_verified"] is True
    assert result["severity"] == "CRITICAL"
    assert result["proof_of_exploit"] is not None
    assert result["reachability"] == "DIRECT_EXTERNAL"


@pytest.mark.asyncio
async def test_verify_single_candidate_unresolved_defaults_to_needs_validation():
    """
    Ambiguous candidate without definitive proof defaults to NEEDS_VALIDATION with no severity penalty.
    """
    candidate = {
        "ruleId": "MISC-001",
        "title": "Potential Weak Cryptography",
        "filePath": "src/crypto.py",
        "codeSnippet": "return hashlib.sha1(data).hexdigest()",
        "severity": "MEDIUM",
    }
    result = await verify_single_candidate(candidate)

    assert result["verdict"] == "NEEDS_VALIDATION"
    assert result["is_poc_verified"] is False
    assert result["severity"] == "UNASSIGNED"
    assert result["unresolved_fact"] is not None


@pytest.mark.asyncio
async def test_verify_single_candidate_with_mock_llm():
    """
    Verifies that when llm_client is provided, it processes the adversarial response.
    """
    mock_llm = MagicMock()
    mock_llm.generate_json = AsyncMock(return_value={
        "verdict": "CONFIRMED",
        "reason": "Exploit path verified via unsanitized controller ingress",
        "proof_of_exploit": "curl -X POST /api/exec -d 'cmd=calc'",
        "reachability": "DIRECT_EXTERNAL",
    })

    candidate = {
        "ruleId": "CUSTOM-001",
        "title": "Custom Protocol Handler",
        "filePath": "src/handler.py",
        "codeSnippet": "eval(untrusted_payload)",
        "severity": "HIGH",
    }
    result = await verify_single_candidate(candidate, llm_client=mock_llm)

    assert result["verdict"] == "CONFIRMED"
    assert result["is_poc_verified"] is True
    assert result["severity"] == "HIGH"
    assert result["proof_of_exploit"] == "curl -X POST /api/exec -d 'cmd=calc'"


@pytest.mark.asyncio
async def test_poc_verifier_node_partitions_findings():
    """
    Validates that poc_verifier_node correctly splits candidates into confirmed,
    needs_validation, and rejected collections in the LangGraph state.
    """
    state: ValidationState = {
        "repo_url": "https://github.com/org/test-repo",
        "findings": [
            # 1. Obvious dummy secret -> REJECTED
            {
                "ruleId": "SECRET-01",
                "title": "Test Dummy Key",
                "filePath": "test/mocks.py",
                "codeSnippet": "API_KEY = 'dummy_placeholder'",
                "severity": "HIGH",
            },
            # 2. Direct SQL injection -> CONFIRMED
            {
                "ruleId": "SAST-SQL-01",
                "title": "SQL Injection",
                "filePath": "routes/db.py",
                "lineNumber": 15,
                "codeSnippet": 'db.execute(f"SELECT * FROM items WHERE id = \'{user_id}\'")',
                "severity": "HIGH",
            },
            # 3. Ambiguous generic alert -> NEEDS_VALIDATION
            {
                "ruleId": "INFO-01",
                "title": "Information Disclosure",
                "filePath": "routes/info.py",
                "codeSnippet": "return {'version': '1.0'}",
                "severity": "LOW",
            },
        ],
    }

    output = await poc_verifier_node(state)

    # Check partitions
    assert len(output["confirmed_findings"]) == 1
    assert len(output["needs_validation_findings"]) == 1
    assert len(output["rejected_findings"]) == 1

    # Findings returned to LangGraph downstream must ONLY be the confirmed set
    assert len(output["findings"]) == 1
    assert output["findings"][0]["verdict"] == "CONFIRMED"
    assert output["completed_agents"] == ["poc_verifier_agent"]

