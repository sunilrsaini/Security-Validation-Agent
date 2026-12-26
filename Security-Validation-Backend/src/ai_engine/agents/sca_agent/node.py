"""
SCA Agent Worker: Software Composition Analysis & Supply Chain Security.
Audits dependency manifests, lockfiles, and package version ranges against known advisory databases,
mapping issues to database security checklists while retaining unmapped dependencies.
"""

from typing import List, Dict, Any
from src.ai_engine.state import ValidationState
from src.ai_engine.tools.scanner_tools import (
    execute_sca_scan,
    fetch_checklists_from_db,
    map_finding_to_checklists,
    fetch_engine_prompt_from_db,
)
from src.ai_engine.guardrails.output_validator import validate_findings_list
from src.ai_engine.prompts.sca_prompts import SCA_SYSTEM_PROMPT, SCA_CHECKLIST_CATEGORIES
from langchain_core.messages import AIMessage


async def sca_agent_node(state: ValidationState) -> dict:
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")

    # 1. Fetch dynamic database-backed prompt and engine configuration
    engine_meta = await fetch_engine_prompt_from_db("sca", fallback_prompt=SCA_SYSTEM_PROMPT)
    active_prompt = engine_meta.get("system_prompt") or SCA_SYSTEM_PROMPT

    log_lines = [
        f"[SCA Agent] Booting Software Composition Analysis blade ({engine_meta.get('tool_engine', 'SCA Engine')}) for {repo}...",
        f"[SCA Agent] Inspecting package manifests (package.json, lockfiles, requirements.txt, poetry.lock, pom.xml, go.mod)...",
        f"[SCA Agent] Identifying known vulnerable direct and transitive dependencies...",
        f"[SCA Agent] Auditing dependency tree against dynamic database security checklists...",
    ]

    # 2. Fetch dynamic database-backed checklists for sca_agent
    db_checklists = await fetch_checklists_from_db("sca_agent")

    # 2. Execute SCA scan
    raw_findings = await execute_sca_scan(workspace)
    processed_findings = []

    for f in raw_findings:
        has_cve = bool(f.get("cve"))
        v_status = "Confirmed from supplied evidence" if has_cve else "Needs external advisory verification"

        # Map finding to active checklists or keep as unmapped
        mapped_f = map_finding_to_checklists(f, db_checklists)

        actual_file = mapped_f.get("filePath") or mapped_f.get("file_path") or ""
        actual_line = str(mapped_f.get("lineNumber") or (mapped_f.get("affectedComponent", "").split(":")[-1] if ":" in str(mapped_f.get("affectedComponent", "")) else "1"))

        mapped_f["agent"] = "sca_agent"
        mapped_f["module"] = "SCA"
        mapped_f["verification_status"] = v_status
        mapped_f["status"] = "Confirmed" if has_cve else "Needs Verification"
        mapped_f["confidence"] = "High" if has_cve else "Medium"
        mapped_f["file_path"] = actual_file
        mapped_f["location"] = {
            "file": actual_file,
            "lines": actual_line
        }
        mapped_f["evidence"] = f"Dependency manifest entry declaring {mapped_f.get('affectedComponent')} (CVE: {mapped_f.get('cve', 'N/A')})"
        mapped_f["attack_scenario"] = (
            f"Application imports vulnerable component {mapped_f.get('affectedComponent')} declared in {actual_file or 'manifest'}. Under specific untrusted input conditions, "
            f"the vulnerability in this version range is exploitable."
        )
        mapped_f["impact"] = mapped_f.get("description") or "Supply chain vulnerability leading to prototype pollution, denial of service, or RCE."
        mapped_f["remediation"] = mapped_f.get("remediationGuidance") or f"Upgrade {mapped_f.get('affectedComponent')} to patched release in manifest and lockfile."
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
                    "agent": "sca_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Violated - Vulnerable Dependency Identified",
                    "finding_count": len(violating),
                    "finding_ids": [f["id"] for f in violating],
                    "reason": f"Discovered {len(violating)} vulnerable package(s) violating control '{chk['title']}'."
                })
            elif not workspace:
                checklist_audit.append({
                    "agent": "sca_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Not assessable",
                    "reason": "Lockfiles not mounted in sandbox; evaluated against database-driven dependency rules."
                })
            else:
                checklist_audit.append({
                    "agent": "sca_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Reviewed - No issue found",
                    "reason": "Package manifests evaluated with no malicious sources or conflicting versions detected for this control."
                })

    # Record unmapped findings
    unmapped = [f for f in validated_findings if not f.get("checklist_code")]
    if unmapped:
        checklist_audit.append({
            "agent": "sca_agent",
            "category": "Unmapped General Dependencies",
            "checklist_code": "GENERAL-UNMAPPED",
            "status": "Unmapped Findings Flagged",
            "finding_count": len(unmapped),
            "finding_ids": [f["id"] for f in unmapped],
            "reason": f"Detected {len(unmapped)} dependency risks without pre-existing checklist mappings."
        })

    log_lines.append(
        f"[SCA Agent] Audit complete: {confirmed_count} confirmed vulnerable dependencies, "
        f"{len(validated_findings)} total findings. Audited against {len(db_checklists)} database checklists."
    )

    return {
        "completed_agents": ["sca_agent"],
        "findings": validated_findings,
        "checklist_audits": checklist_audit,
        "messages": [AIMessage(content="\n".join(log_lines))]
    }
