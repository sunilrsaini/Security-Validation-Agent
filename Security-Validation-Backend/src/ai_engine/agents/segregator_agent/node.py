"""
Response Segregator Agent Worker.
Ingests, normalizes, deduplicates, and segregates the findings and raw outputs from all
specialized security worker blades (SAST, SCA, DAST, Secrets, IaC).
Structures findings by severity tier, agent domain, and verification confidence,
preparing the authoritative dataset for the Delta Gate Arbiter.
"""

from typing import Dict, Any, List
from datetime import datetime, timezone
from src.ai_engine.state import ValidationState
from langchain_core.messages import AIMessage

SEVERITY_TIERS = ["CRITICAL", "HIGH", "MEDIUM", "MED", "LOW", "INFO"]

async def response_segregator_node(state: ValidationState) -> dict:
    raw_findings = state.get("findings", [])
    completed_agents = state.get("completed_agents", [])
    
    # 1. Normalization & Segregation by Security Domain (Module)
    domain_segregation: Dict[str, List[Dict[str, Any]]] = {
        "SAST": [],
        "SCA": [],
        "DAST": [],
        "SECRETS": [],
        "IAC": [],
        "AI_SECURITY": [],
        "PRIVACY": [],
        "CONTAINER": [],
        "API_CONTRACT": [],
        "OTHER": [],
    }
    
    # 2. Segregation by Severity Tier
    severity_segregation: Dict[str, List[Dict[str, Any]]] = {
        "CRITICAL": [],
        "HIGH": [],
        "MEDIUM": [],
        "LOW": [],
        "INFO": [],
    }
    
    # 3. Segregation by Verification Status
    status_segregation: Dict[str, List[Dict[str, Any]]] = {
        "Confirmed": [],
        "Needs Verification": [],
        "Suppressed": [],
    }

    normalized_findings: List[Dict[str, Any]] = []
    seen_fps = set()

    for idx, f in enumerate(raw_findings):
        rule_key = str(f.get("ruleId") or f.get("rule_id") or "")
        file_key = str(f.get("filePath") or f.get("file_path") or "")
        line_key = str(f.get("lineNumber") or f.get("line_number") or "")
        title_key = str(f.get("title") or "")
        fp = f"{rule_key}::{file_key}::{line_key}::{title_key}"
        if fp in seen_fps and fp != "::::":
            continue
        seen_fps.add(fp)

        # Resolve module domain
        module = (f.get("module") or f.get("agent_source") or "SAST").upper()
        if "AI" in module or "LLM" in module:
            target_mod = "AI_SECURITY"
        elif "PRIV" in module or "GDPR" in module:
            target_mod = "PRIVACY"
        elif "CONTAINER" in module or "DOCKER" in module or "OCI" in module:
            target_mod = "CONTAINER"
        elif "API" in module or "CONTRACT" in module or "OPENAPI" in module:
            target_mod = "API_CONTRACT"
        elif "SAST" in module:
            target_mod = "SAST"
        elif "SCA" in module:
            target_mod = "SCA"
        elif "DAST" in module:
            target_mod = "DAST"
        elif "SECRET" in module:
            target_mod = "SECRETS"
        elif "IAC" in module or "CLOUD" in module:
            target_mod = "IAC"
        else:
            target_mod = "OTHER"

        # Resolve severity
        sev = (f.get("severity") or "MEDIUM").upper()
        if sev == "MED":
            sev = "MEDIUM"
        if sev not in severity_segregation:
            sev = "MEDIUM"

        # Resolve CVSS
        cvss = float(f.get("cvss") or (9.2 if sev == "CRITICAL" else 7.8 if sev == "HIGH" else 5.2 if sev == "MEDIUM" else 2.5))

        # Resolve status
        status = f.get("status") or ("Confirmed" if sev in ("CRITICAL", "HIGH") and f.get("codeSnippet") else "Needs Verification")

        # Standardized finding structure
        norm_item = {
            "id": f.get("id") or f"FIND-{target_mod}-{idx+1:03d}",
            "ruleId": f.get("ruleId") or f.get("rule_id") or f"RULE-{target_mod}-{idx+1}",
            "title": f.get("title") or "Unclassified Vulnerability",
            "description": f.get("description") or "",
            "severity": sev,
            "cvss": cvss,
            "cve": f.get("cve"),
            "cwe": f.get("cwe"),
            "module": target_mod,
            "filePath": f.get("filePath") or f.get("file_path") or "src/app.py",
            "lineNumber": f.get("lineNumber") or f.get("line_number"),
            "codeSnippet": f.get("codeSnippet") or f.get("code_snippet"),
            "remediationGuidance": f.get("remediationGuidance") or f.get("remediation") or "",
            "agent": f.get("agent") or f.get("agent_source") or f"{target_mod.lower()}_agent",
            "status": status,
            "confidence": f.get("confidence") or ("High" if status == "Confirmed" else "Medium"),
            "evidence": f.get("evidence") or f.get("codeSnippet") or "",
            "affectedComponent": f.get("affectedComponent") or f.get("filePath") or "target-component",
            "checklistBinding": f.get("checklistBinding") or f.get("checklist_id"),
        }

        normalized_findings.append(norm_item)
        domain_segregation[target_mod].append(norm_item)
        severity_segregation[sev].append(norm_item)
        if status in status_segregation:
            status_segregation[status].append(norm_item)
        else:
            status_segregation["Needs Verification"].append(norm_item)

    # Telemetry and logging
    crit_count = len(severity_segregation["CRITICAL"])
    high_count = len(severity_segregation["HIGH"])
    med_count = len(severity_segregation["MEDIUM"])
    low_count = len(severity_segregation["LOW"])

    active_domains = [k for k, v in domain_segregation.items() if len(v) > 0]

    log_lines = [
        f"[Response Segregator] Segregating and classifying candidate findings across completed worker blades...",
        f"[Response Segregator] Total Raw Findings Analyzed: {len(normalized_findings)} across {len(active_domains)} security domains ({', '.join(active_domains)}).",
        f"[Response Segregator] Severity Breakdown: {crit_count} Critical, {high_count} High, {med_count} Medium, {low_count} Low.",
        f"[Response Segregator] Verification Classification: {len(status_segregation['Confirmed'])} Confirmed Actionable, {len(status_segregation['Needs Verification'])} Requiring Runtime Verification.",
        f"[Response Segregator] Response payload normalized and securely formatted for Delta Gate Decision Arbiter.",
    ]

    return {
        "findings": normalized_findings,
        "completed_agents": ["segregator_agent"],
        "messages": [AIMessage(content="\n".join(log_lines))],
    }
