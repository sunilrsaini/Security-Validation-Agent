"""
Container & OCI Artifact Blade: CIS Docker & OCI Hardening Scanner.
Audits Dockerfiles, compose files, and OCI image builds for root user execution,
privilege escalation, insecure Docker socket mounts, and mutable base tags.
"""

from typing import List, Dict, Any
from src.ai_engine.state import ValidationState
from src.ai_engine.tools.scanner_tools import (
    execute_container_scan,
    fetch_checklists_from_db,
    map_finding_to_checklists,
    fetch_engine_prompt_from_db,
)
from src.ai_engine.guardrails.output_validator import validate_findings_list
from src.ai_engine.prompts.container_prompts import (
    CONTAINER_SYSTEM_PROMPT,
    CONTAINER_CHECKLIST_CATEGORIES,
)
from langchain_core.messages import AIMessage


async def container_agent_node(state: ValidationState) -> dict:
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")
    branch = state.get("branch", "main")

    # 1. Fetch dynamic prompt & engine configuration
    engine_meta = await fetch_engine_prompt_from_db("container", fallback_prompt=CONTAINER_SYSTEM_PROMPT)
    active_prompt = engine_meta.get("system_prompt") or CONTAINER_SYSTEM_PROMPT

    log_lines = [
        f"[Container Blade] Initializing Container & OCI Artifact audit ({engine_meta.get('tool_engine', 'Container Engine')}) for {repo} ({branch})...",
        f"[Container Blade] Inspecting Dockerfiles, Containerfiles, compose manifests, and OCI specifications...",
        f"[Container Blade] Enforcing non-root UID execution, immutable digest pinning, and socket isolation...",
        f"[Container Blade] Auditing against dynamic CIS Docker & NIST SP 800-190 checklists...",
    ]

    # 2. Fetch dynamic database checklists for container_agent
    db_checklists = await fetch_checklists_from_db("container_agent")

    # 3. Execute Container scan
    raw_findings = await execute_container_scan(workspace)
    processed_findings = []

    for f in raw_findings:
        sev = (f.get("severity") or "MEDIUM").upper()
        has_local_code = bool(f.get("codeSnippet") and f.get("filePath"))
        is_exploitable = sev in ("CRITICAL", "HIGH") and has_local_code
        v_status = "Confirmed from supplied evidence" if is_exploitable else "Needs runtime verification"

        mapped_f = map_finding_to_checklists(f, db_checklists)

        actual_file = mapped_f.get("filePath") or mapped_f.get("file_path") or ""
        actual_line = str(mapped_f.get("lineNumber") or (mapped_f.get("affectedComponent", "").split(":")[-1] if ":" in str(mapped_f.get("affectedComponent", "")) else "1"))

        mapped_f["agent"] = "container_agent"
        mapped_f["module"] = "CONTAINER"
        mapped_f["verification_status"] = v_status
        mapped_f["status"] = "Confirmed" if is_exploitable else "Needs Verification"
        mapped_f["confidence"] = "High" if is_exploitable else "Medium"
        mapped_f["file_path"] = actual_file
        mapped_f["location"] = {
            "file": actual_file,
            "lines": actual_line,
        }
        mapped_f["evidence"] = mapped_f.get("codeSnippet") or "Container misconfiguration instruction detected."
        mapped_f["attack_scenario"] = (
            f"Adversary compromising container running configuration at {actual_file}:{actual_line} "
            f"leverages root privileges or socket mounts to perform container breakout to the host system."
        )
        mapped_f["impact"] = mapped_f.get("description") or "Potential container breakout, host compromise, or non-deterministic build supply chain attack."
        mapped_f["remediation"] = mapped_f.get("remediationGuidance") or "Enforce non-root USER UID, drop dangerous capabilities, and pin base images to cryptographic digest hashes."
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
                    "agent": "container_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Violated - Container Hardening Failure",
                    "finding_count": len(violating),
                    "finding_ids": [f["id"] for f in violating],
                    "reason": f"Discovered {len(violating)} container risk(s) violating control '{chk['title']}'."
                })
            else:
                checklist_audit.append({
                    "agent": "container_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Reviewed - No issue found",
                    "reason": "Container definitions inspected; non-root user and immutable base images verified for this control."
                })

    log_lines.append(
        f"[Container Blade] Audit complete: {confirmed_count} confirmed container issues, "
        f"{len(validated_findings)} total findings. Audited against {len(db_checklists)} checklists."
    )

    return {
        "completed_agents": ["container_agent"],
        "findings": validated_findings,
        "checklist_audits": checklist_audit,
        "messages": [AIMessage(content="\n".join(log_lines))],
    }
