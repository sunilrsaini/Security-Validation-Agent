"""
IaC Agent Worker: Cloud & Infrastructure as Code Misconfiguration Guard.
Reviews Terraform, Kubernetes, Docker, and CI/CD configurations for security risks,
mapping findings to database checklists while preserving unmapped infrastructure misconfigurations.
"""

from typing import List, Dict, Any
from src.ai_engine.state import ValidationState
from src.ai_engine.tools.scanner_tools import (
    execute_iac_scan,
    fetch_checklists_from_db,
    map_finding_to_checklists,
    fetch_engine_prompt_from_db,
)
from src.ai_engine.guardrails.output_validator import validate_findings_list
from src.ai_engine.prompts.iac_prompts import IAC_SYSTEM_PROMPT, IAC_CHECKLIST_CATEGORIES
from langchain_core.messages import AIMessage


async def iac_agent_node(state: ValidationState) -> dict:
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")

    # 1. Fetch dynamic database-backed prompt and engine configuration
    engine_meta = await fetch_engine_prompt_from_db("iac", fallback_prompt=IAC_SYSTEM_PROMPT)
    active_prompt = engine_meta.get("system_prompt") or IAC_SYSTEM_PROMPT

    log_lines = [
        f"[IaC Agent] Booting Infrastructure as Code security auditor ({engine_meta.get('tool_engine', 'IaC Engine')}) for {repo}...",
        f"[IaC Agent] Inspecting Terraform (*.tf), Kubernetes (*.yaml), Helm, and Dockerfiles...",
        f"[IaC Agent] Citing exact resources and stating explicit deployment and network exposure assumptions...",
        f"[IaC Agent] Auditing infrastructure definitions against dynamic database security checklists...",
    ]

    # 2. Fetch dynamic database checklists for iac_agent
    db_checklists = await fetch_checklists_from_db("iac_agent")

    # 2. Execute IaC scan
    raw_findings = await execute_iac_scan(workspace)
    processed_findings = []

    for f in raw_findings:
        is_concrete = bool(f.get("filePath") and f.get("affectedComponent"))
        v_status = "Confirmed from supplied evidence" if is_concrete else "Needs runtime verification"

        # Map finding to active checklists or keep as unmapped
        mapped_f = map_finding_to_checklists(f, db_checklists)

        actual_file = mapped_f.get("filePath") or mapped_f.get("file_path") or ""
        actual_line = str(mapped_f.get("lineNumber") or (mapped_f.get("affectedComponent", "").split(":")[-1] if ":" in str(mapped_f.get("affectedComponent", "")) else "1"))

        mapped_f["agent"] = "iac_agent"
        mapped_f["module"] = "IAC"
        mapped_f["verification_status"] = v_status
        mapped_f["status"] = "Confirmed" if is_concrete else "Needs Verification"
        mapped_f["confidence"] = "High" if is_concrete else "Medium"
        mapped_f["file_path"] = actual_file
        mapped_f["location"] = {
            "file": actual_file,
            "lines": actual_line
        }
        mapped_f["evidence"] = f"Resource definition for {mapped_f.get('affectedComponent')} in {actual_file}"
        mapped_f["attack_scenario"] = (
            f"Misconfiguration in {mapped_f.get('affectedComponent')} permits unauthorized lateral movement, "
            f"container breakout, or public ingress exposure under staging/production assumptions."
        )
        mapped_f["impact"] = mapped_f.get("description") or "Privilege escalation, container breakout, or unauthorized cloud resource access."
        mapped_f["remediation"] = mapped_f.get("remediationGuidance") or "Enforce declarative CIS benchmarks in manifest (e.g. runAsNonRoot, restrict ingress CIDRs)."
        mapped_f["exactResource"] = mapped_f.get("affectedComponent", "deployment.yaml")
        mapped_f["exposureAssumptions"] = "Assumes resource is provisioned with cluster/cloud network connectivity."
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
                    "agent": "iac_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Violated - Infrastructure Misconfiguration Flagged",
                    "finding_count": len(violating),
                    "finding_ids": [f["id"] for f in violating],
                    "reason": f"Discovered {len(violating)} misconfiguration(s) violating control '{chk['title']}'."
                })
            elif not workspace:
                checklist_audit.append({
                    "agent": "iac_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Not assessable",
                    "reason": "Infrastructure manifests not mounted in local test sandbox; evaluated against database-driven IaC rules."
                })
            else:
                checklist_audit.append({
                    "agent": "iac_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Reviewed - No issue found",
                    "reason": "Terraform and container manifests evaluated with no non-compliant resources detected for this control."
                })

    # Record unmapped findings
    unmapped = [f for f in validated_findings if not f.get("checklist_code")]
    if unmapped:
        checklist_audit.append({
            "agent": "iac_agent",
            "category": "Unmapped General Infrastructure Issues",
            "checklist_code": "GENERAL-UNMAPPED",
            "status": "Unmapped Findings Flagged",
            "finding_count": len(unmapped),
            "finding_ids": [f["id"] for f in unmapped],
            "reason": f"Detected {len(unmapped)} infrastructure misconfigurations without pre-existing checklist mappings."
        })

    log_lines.append(
        f"[IaC Agent] Review complete: {confirmed_count} confirmed misconfigurations, "
        f"{len(validated_findings)} total findings. Audited against {len(db_checklists)} database checklists."
    )

    return {
        "completed_agents": ["iac_agent"],
        "findings": validated_findings,
        "checklist_audits": checklist_audit,
        "messages": [AIMessage(content="\n".join(log_lines))]
    }
