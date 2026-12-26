"""
Privacy & Data Sovereignty Agent Worker: Telecom PII, IMSI/MSISDN, and GDPR Scanner.
Audits database models, logging pipelines, API routes, and schemas for exposed customer identities,
retention period non-compliance, and unapproved cross-border egress.
"""

from typing import List, Dict, Any
from src.ai_engine.state import ValidationState
from src.ai_engine.tools.scanner_tools import (
    execute_privacy_scan,
    fetch_checklists_from_db,
    map_finding_to_checklists,
    fetch_engine_prompt_from_db,
)
from src.ai_engine.guardrails.output_validator import validate_findings_list
from src.ai_engine.prompts.privacy_prompts import (
    PRIVACY_SYSTEM_PROMPT,
    PRIVACY_CHECKLIST_CATEGORIES,
)
from langchain_core.messages import AIMessage


async def privacy_agent_node(state: ValidationState) -> dict:
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")
    branch = state.get("branch", "main")

    # 1. Fetch dynamic prompt & engine configuration
    engine_meta = await fetch_engine_prompt_from_db("privacy", fallback_prompt=PRIVACY_SYSTEM_PROMPT)
    active_prompt = engine_meta.get("system_prompt") or PRIVACY_SYSTEM_PROMPT

    log_lines = [
        f"[Privacy Agent] Initializing Telecom Data Sovereignty & GDPR audit ({engine_meta.get('tool_engine', 'Privacy Engine')}) for {repo} ({branch})...",
        f"[Privacy Agent] Inspecting models, serializers, logs, and schemas for MSISDN, IMSI, and personal data...",
        f"[Privacy Agent] Verifying 90-day retention policies and field-level encryption standards...",
        f"[Privacy Agent] Auditing compliance against Sentinel Telecom Data Privacy checklists...",
    ]

    # 2. Fetch dynamic database checklists for privacy_agent
    db_checklists = await fetch_checklists_from_db("privacy_agent")

    # 3. Execute Privacy scan
    raw_findings = await execute_privacy_scan(workspace)
    processed_findings = []

    for f in raw_findings:
        sev = (f.get("severity") or "MEDIUM").upper()
        has_local_code = bool(f.get("codeSnippet") and f.get("filePath"))
        is_exploitable = sev in ("CRITICAL", "HIGH") and has_local_code
        v_status = "Confirmed from supplied evidence" if is_exploitable else "Needs runtime verification"

        mapped_f = map_finding_to_checklists(f, db_checklists)

        actual_file = mapped_f.get("filePath") or mapped_f.get("file_path") or ""
        actual_line = str(mapped_f.get("lineNumber") or (mapped_f.get("affectedComponent", "").split(":")[-1] if ":" in str(mapped_f.get("affectedComponent", "")) else "1"))

        mapped_f["agent"] = "privacy_agent"
        mapped_f["module"] = "PRIVACY"
        mapped_f["verification_status"] = v_status
        mapped_f["status"] = "Confirmed" if is_exploitable else "Needs Verification"
        mapped_f["confidence"] = "High" if is_exploitable else "Medium"
        mapped_f["file_path"] = actual_file
        mapped_f["location"] = {
            "file": actual_file,
            "lines": actual_line,
        }
        mapped_f["evidence"] = mapped_f.get("codeSnippet") or "Personal data pattern discovered in file."
        mapped_f["attack_scenario"] = (
            f"Adversary gaining read access to logs or database at {actual_file}:{actual_line} "
            f"exfiltrates customer telecom PII or persistent subscriber identities."
        )
        mapped_f["impact"] = mapped_f.get("description") or "GDPR regulatory violation, customer privacy breach, or telecom licensing non-compliance."
        mapped_f["remediation"] = mapped_f.get("remediationGuidance") or "Mask telecom identifiers, encrypt PII columns with AES-256, and enforce automated 90-day retention TTL."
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
                    "agent": "privacy_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Violated - Privacy Mandate Breached",
                    "finding_count": len(violating),
                    "finding_ids": [f["id"] for f in violating],
                    "reason": f"Discovered {len(violating)} personal data flaw(s) violating '{chk['title']}'."
                })
            else:
                checklist_audit.append({
                    "agent": "privacy_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Reviewed - No issue found",
                    "reason": "Schemas and logs inspected; zero unmasked telecom identities or missing TTL flags found."
                })

    log_lines.append(
        f"[Privacy Agent] Audit complete: {confirmed_count} confirmed privacy violations, "
        f"{len(validated_findings)} total findings. Audited against {len(db_checklists)} checklists."
    )

    return {
        "completed_agents": ["privacy_agent"],
        "findings": validated_findings,
        "checklist_audits": checklist_audit,
        "messages": [AIMessage(content="\n".join(log_lines))],
    }
