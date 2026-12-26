"""
Secrets Agent Worker: Secret Leakage & High-Entropy Token Scanner.
Identifies credentials, private keys, and API tokens without reproducing raw secrets,
distinguishing real credentials from test placeholders, mapping to database checklists,
and preserving unmapped secret discoveries with full fidelity.
"""

from typing import List, Dict, Any
from src.ai_engine.state import ValidationState
from src.ai_engine.tools.scanner_tools import (
    execute_secrets_scan,
    fetch_checklists_from_db,
    map_finding_to_checklists,
    fetch_engine_prompt_from_db,
)
from src.ai_engine.guardrails.output_validator import validate_findings_list
from src.ai_engine.prompts.secrets_prompts import SECRETS_SYSTEM_PROMPT, SECRETS_CHECKLIST_CATEGORIES
from langchain_core.messages import AIMessage


async def secrets_agent_node(state: ValidationState) -> dict:
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")

    # 1. Fetch dynamic database-backed prompt and engine configuration
    engine_meta = await fetch_engine_prompt_from_db("secrets", fallback_prompt=SECRETS_SYSTEM_PROMPT)
    active_prompt = engine_meta.get("system_prompt") or SECRETS_SYSTEM_PROMPT

    log_lines = [
        f"[Secrets Agent] Booting Secrets Scanner blade ({engine_meta.get('tool_engine', 'Secrets Engine')}) for {repo}...",
        f"[Secrets Agent] Inspecting configuration files, .env, CI/CD pipelines, and source trees for secrets...",
        f"[Secrets Agent] Enforcing strict redaction: zero raw secret leakage in outputs...",
        f"[Secrets Agent] Auditing credential exposure against dynamic database security checklists...",
    ]

    # 2. Fetch dynamic database checklists for secrets_agent
    db_checklists = await fetch_checklists_from_db("secrets_agent")

    # 2. Execute Secrets scan
    raw_findings = await execute_secrets_scan(workspace)
    processed_findings = []

    for f in raw_findings:
        snippet = f.get("codeSnippet", "").lower()
        is_test_fixture = any(kw in snippet for kw in ("test", "example", "mock", "dummy", "sample"))
        v_status = "Needs runtime verification" if is_test_fixture else "Confirmed from supplied evidence"

        # Map finding to active checklists or keep as unmapped
        mapped_f = map_finding_to_checklists(f, db_checklists)

        actual_file = mapped_f.get("filePath") or mapped_f.get("file_path") or ""
        actual_line = str(mapped_f.get("lineNumber") or (mapped_f.get("affectedComponent", "").split(":")[-1] if ":" in str(mapped_f.get("affectedComponent", "")) else "1"))

        mapped_f["agent"] = "secrets_agent"
        mapped_f["module"] = "SECRETS"
        mapped_f["verification_status"] = v_status
        mapped_f["status"] = "Needs Verification" if is_test_fixture else "Confirmed"
        mapped_f["confidence"] = "Medium" if is_test_fixture else "High"
        mapped_f["file_path"] = actual_file
        mapped_f["location"] = {
            "file": actual_file,
            "lines": actual_line
        }
        mapped_f["evidence"] = mapped_f.get("codeSnippet") or "Masked secret token detected in text file."
        mapped_f["attack_scenario"] = (
            f"Credential exposed in {actual_file or 'target file'} at line {actual_line} allows unauthorized impersonation "
            f"or API access if active and unrevoked."
        )
        mapped_f["impact"] = "High-privilege unauthorized repository, cloud infrastructure, or API access."
        mapped_f["remediation"] = mapped_f.get("remediationGuidance") or "Revoke credential immediately, purge from commit history, and store in HashiCorp Vault or Cloud Secrets Manager."
        mapped_f["isPotentialPlaceholder"] = is_test_fixture
        processed_findings.append(mapped_f)

    validated_findings = validate_findings_list(processed_findings)
    confirmed_count = sum(1 for f in validated_findings if f.get("status") == "Confirmed")
    unverified_count = sum(1 for f in validated_findings if f.get("status") == "Needs Verification")

    # 3. Generate Bidirectional Checklist Coverage Audit
    checklist_audit: List[Dict[str, Any]] = []

    if db_checklists:
        for chk in db_checklists:
            violating = [f for f in validated_findings if f.get("checklist_code") == chk["code"]]
            if violating:
                checklist_audit.append({
                    "agent": "secrets_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Violated - Secret Exposure Flagged",
                    "finding_count": len(violating),
                    "finding_ids": [f["id"] for f in violating],
                    "reason": f"Discovered {len(violating)} credential leak(s) violating control '{chk['title']}'."
                })
            elif not workspace:
                checklist_audit.append({
                    "agent": "secrets_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Not assessable",
                    "reason": "Files not mounted in local test sandbox; evaluated against database-driven secret rules."
                })
            else:
                checklist_audit.append({
                    "agent": "secrets_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Reviewed - No issue found",
                    "reason": "Source code and configs inspected with zero unmasked keys or active tokens discovered for this control."
                })

    # Record unmapped findings
    unmapped = [f for f in validated_findings if not f.get("checklist_code")]
    if unmapped:
        checklist_audit.append({
            "agent": "secrets_agent",
            "category": "Unmapped General Secrets",
            "checklist_code": "GENERAL-UNMAPPED",
            "status": "Unmapped Findings Flagged",
            "finding_count": len(unmapped),
            "finding_ids": [f["id"] for f in unmapped],
            "reason": f"Detected {len(unmapped)} exposed credentials without pre-existing checklist mappings."
        })

    log_lines.append(
        f"[Secrets Agent] Scan complete: {confirmed_count} confirmed secret exposures, "
        f"{len(validated_findings)} total findings. Audited against {len(db_checklists)} database checklists."
    )

    return {
        "completed_agents": ["secrets_agent"],
        "findings": validated_findings,
        "checklist_audits": checklist_audit,
        "messages": [AIMessage(content="\n".join(log_lines))]
    }
