"""
DAST Agent Worker: Dynamic Application Security Testing & API Ingress Fuzzing.
Assesses externally reachable behavior within authorized test boundaries,
mapping findings to database checklists while preserving unmapped ingress vulnerabilities.
"""

from typing import List, Dict, Any
from src.ai_engine.state import ValidationState
from src.ai_engine.tools.scanner_tools import (
    execute_dast_scan,
    fetch_checklists_from_db,
    map_finding_to_checklists,
    fetch_engine_prompt_from_db,
)
from src.ai_engine.guardrails.output_validator import validate_findings_list
from src.ai_engine.prompts.dast_prompts import DAST_SYSTEM_PROMPT, DAST_CHECKLIST_CATEGORIES
from langchain_core.messages import AIMessage


async def dast_agent_node(state: ValidationState) -> dict:
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")

    # 1. Fetch dynamic database-backed prompt and engine configuration
    engine_meta = await fetch_engine_prompt_from_db("dast", fallback_prompt=DAST_SYSTEM_PROMPT)
    active_prompt = engine_meta.get("system_prompt") or DAST_SYSTEM_PROMPT

    log_lines = [
        f"[DAST Agent] Initializing authorized Dynamic Testing assessment ({engine_meta.get('tool_engine', 'DAST Engine')}) for {repo}...",
        f"[DAST Agent] Scope: Non-destructive review of ingress contracts, API routes, and security headers...",
        f"[DAST Agent] Separating observed runtime evidence from speculative hypotheses...",
        f"[DAST Agent] Auditing API behavior against dynamic database security checklists...",
    ]

    # 2. Fetch dynamic database checklists for dast_agent
    db_checklists = await fetch_checklists_from_db("dast_agent")

    # 2. Execute DAST scan
    raw_findings = await execute_dast_scan(workspace, repo)
    processed_findings = []

    for f in raw_findings:
        is_observed = bool(workspace and f.get("filePath"))
        v_status = "Confirmed from supplied evidence" if is_observed else "Needs runtime verification"

        # Map finding to active checklists or keep as unmapped
        mapped_f = map_finding_to_checklists(f, db_checklists)

        actual_file = mapped_f.get("filePath") or mapped_f.get("file_path") or ""
        actual_line = str(mapped_f.get("lineNumber") or (mapped_f.get("affectedComponent", "").split(":")[-1] if ":" in str(mapped_f.get("affectedComponent", "")) else "1"))

        mapped_f["agent"] = "dast_agent"
        mapped_f["module"] = "DAST"
        mapped_f["verification_status"] = v_status
        mapped_f["status"] = "Confirmed" if is_observed else "Needs Verification"
        mapped_f["confidence"] = "High" if is_observed else "Medium"
        mapped_f["file_path"] = actual_file
        mapped_f["location"] = {
            "file": actual_file,
            "lines": actual_line
        }
        mapped_f["evidence"] = mapped_f.get("codeSnippet") or f"Ingress/route specification configuring endpoint {mapped_f.get('affectedComponent')}"
        mapped_f["attack_scenario"] = (
            f"Adversary sends HTTP request to {mapped_f.get('affectedComponent')} in {actual_file or 'configuration'} without trusted origin verification, "
            f"observing exposed headers or unrestricted access."
        )
        mapped_f["impact"] = mapped_f.get("description") or "Ingress policy bypass, cross-origin data theft, or schema exposure."
        mapped_f["remediation"] = mapped_f.get("remediationGuidance") or "Apply reverse-proxy security headers and disable debug/introspection features in production."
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
                    "agent": "dast_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Violated - Dynamic Defect Identified",
                    "finding_count": len(violating),
                    "finding_ids": [f["id"] for f in violating],
                    "reason": f"Discovered {len(violating)} ingress defect(s) violating control '{chk['title']}'."
                })
            elif not workspace:
                checklist_audit.append({
                    "agent": "dast_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Not assessable",
                    "reason": "Ingress configurations not mounted in local test sandbox; evaluated against database-driven DAST rules."
                })
            else:
                checklist_audit.append({
                    "agent": "dast_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Reviewed - No issue found",
                    "reason": "Ingress manifests evaluated with no open route disclosures or exposed endpoints detected for this control."
                })

    # Record unmapped findings
    unmapped = [f for f in validated_findings if not f.get("checklist_code")]
    if unmapped:
        checklist_audit.append({
            "agent": "dast_agent",
            "category": "Unmapped General Ingress Issues",
            "checklist_code": "GENERAL-UNMAPPED",
            "status": "Unmapped Findings Flagged",
            "finding_count": len(unmapped),
            "finding_ids": [f["id"] for f in unmapped],
            "reason": f"Detected {len(unmapped)} dynamic/ingress defects without pre-existing checklist mappings."
        })

    log_lines.append(
        f"[DAST Agent] Review complete: {confirmed_count} confirmed ingress findings, "
        f"{len(validated_findings)} total findings. Audited against {len(db_checklists)} database checklists."
    )

    return {
        "completed_agents": ["dast_agent"],
        "findings": validated_findings,
        "checklist_audits": checklist_audit,
        "messages": [AIMessage(content="\n".join(log_lines))]
    }
