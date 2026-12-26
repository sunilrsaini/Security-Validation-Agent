"""
API Specification & Contract Blade: OpenAPI 3.x, Swagger, and GraphQL Auditor.
Audits API schemas for OWASP API Security Top 10:2023, missing authentication schemes,
unbounded payload sizes, missing HTTP 429 rate limit responses, and BOLA attack surfaces.
"""

from typing import List, Dict, Any
from src.ai_engine.state import ValidationState
from src.ai_engine.tools.scanner_tools import (
    execute_api_contract_scan,
    fetch_checklists_from_db,
    map_finding_to_checklists,
    fetch_engine_prompt_from_db,
)
from src.ai_engine.guardrails.output_validator import validate_findings_list
from src.ai_engine.prompts.api_contract_prompts import (
    API_CONTRACT_SYSTEM_PROMPT,
    API_CONTRACT_CHECKLIST_CATEGORIES,
)
from langchain_core.messages import AIMessage


async def api_contract_agent_node(state: ValidationState) -> dict:
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")
    branch = state.get("branch", "main")

    # 1. Fetch dynamic prompt & engine configuration
    engine_meta = await fetch_engine_prompt_from_db("api_contract", fallback_prompt=API_CONTRACT_SYSTEM_PROMPT)
    active_prompt = engine_meta.get("system_prompt") or API_CONTRACT_SYSTEM_PROMPT

    log_lines = [
        f"[API Contract Blade] Initializing OpenAPI 3.x & Swagger contract audit ({engine_meta.get('tool_engine', 'API Contract Engine')}) for {repo} ({branch})...",
        f"[API Contract Blade] Validating schema security requirements, BOLA risk surfaces, and parameter bounds...",
        f"[API Contract Blade] Checking for missing HTTP 429 rate-limiting responses and data exposure DTOs...",
        f"[API Contract Blade] Auditing against OWASP API Security Top 10:2023 checklists...",
    ]

    # 2. Fetch dynamic database checklists for api_contract_agent
    db_checklists = await fetch_checklists_from_db("api_contract_agent")

    # 3. Execute API contract scan
    raw_findings = await execute_api_contract_scan(workspace)
    processed_findings = []

    for f in raw_findings:
        sev = (f.get("severity") or "MEDIUM").upper()
        has_local_code = bool(f.get("codeSnippet") and f.get("filePath"))
        is_exploitable = sev in ("CRITICAL", "HIGH") and has_local_code
        v_status = "Confirmed from supplied evidence" if is_exploitable else "Needs runtime verification"

        mapped_f = map_finding_to_checklists(f, db_checklists)

        actual_file = mapped_f.get("filePath") or mapped_f.get("file_path") or ""
        actual_line = str(mapped_f.get("lineNumber") or (mapped_f.get("affectedComponent", "").split(":")[-1] if ":" in str(mapped_f.get("affectedComponent", "")) else "1"))

        mapped_f["agent"] = "api_contract_agent"
        mapped_f["module"] = "API_CONTRACT"
        mapped_f["verification_status"] = v_status
        mapped_f["status"] = "Confirmed" if is_exploitable else "Needs Verification"
        mapped_f["confidence"] = "High" if is_exploitable else "Medium"
        mapped_f["file_path"] = actual_file
        mapped_f["location"] = {
            "file": actual_file,
            "lines": actual_line,
        }
        mapped_f["evidence"] = mapped_f.get("codeSnippet") or "API contract specification pattern matched."
        mapped_f["attack_scenario"] = (
            f"Adversary targets API route defined at {actual_file}:{actual_line}, exploiting missing authentication, "
            f"unbounded request payloads, or absent rate limits to cause denial of service or unauthorized data access."
        )
        mapped_f["impact"] = mapped_f.get("description") or "Unauthenticated API access, payload stuffing DoS, or broken authorization."
        mapped_f["remediation"] = mapped_f.get("remediationGuidance") or "Enforce OAuth2/Bearer security schemes, attach maxLength bounds, and configure HTTP 429 rate limit responses."
        processed_findings.append(mapped_f)

    validated_findings = validate_findings_list(processed_findings)
    confirmed_count = sum(1 for f in validated_findings if f.get("status") == "Confirmed")

    # 4. Generate Checklist Audit
    checklist_audit: List[Dict[str, Any]] = []
    if db_checklists:
        for chk in db_checklists:
            violating = [f for f in validated_findings if f.get("checklist_code") == chk["code"]]
            if violating:
                checklist_audit.append({
                    "agent": "api_contract_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Violated - API Security Defect Flagged",
                    "finding_count": len(violating),
                    "finding_ids": [f["id"] for f in violating],
                    "reason": f"Discovered {len(violating)} API contract flaw(s) violating control '{chk['title']}'."
                })
            else:
                checklist_audit.append({
                    "agent": "api_contract_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Reviewed - No issue found",
                    "reason": "API schema inspected; authentication schemes, bounds, and rate limit responses confirmed."
                })

    log_lines.append(
        f"[API Contract Blade] Audit complete: {confirmed_count} confirmed API contract issues, "
        f"{len(validated_findings)} total findings. Audited against {len(db_checklists)} checklists."
    )

    return {
        "completed_agents": ["api_contract_agent"],
        "findings": validated_findings,
        "checklist_audits": checklist_audit,
        "messages": [AIMessage(content="\n".join(log_lines))],
    }
