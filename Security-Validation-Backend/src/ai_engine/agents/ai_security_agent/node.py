"""
AI & LLM Security Blade: OWASP Top 10 for LLM:2025 Scanner.
Audits Generative AI, RAG pipelines, LangChain/LlamaIndex code, agent tool invocations,
and prompts for prompt injection, insecure output sinks, excessive agency, and vector leakage.
"""

from typing import List, Dict, Any
from src.ai_engine.state import ValidationState
from src.ai_engine.tools.scanner_tools import (
    execute_ai_security_scan,
    fetch_checklists_from_db,
    map_finding_to_checklists,
    fetch_engine_prompt_from_db,
)
from src.ai_engine.guardrails.output_validator import validate_findings_list
from src.ai_engine.prompts.ai_security_prompts import (
    AI_SECURITY_SYSTEM_PROMPT,
    AI_SECURITY_CHECKLIST_CATEGORIES,
)
from langchain_core.messages import AIMessage


async def ai_security_agent_node(state: ValidationState) -> dict:
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")
    branch = state.get("branch", "main")

    # 1. Fetch dynamic prompt & engine configuration
    engine_meta = await fetch_engine_prompt_from_db("ai_security", fallback_prompt=AI_SECURITY_SYSTEM_PROMPT)
    active_prompt = engine_meta.get("system_prompt") or AI_SECURITY_SYSTEM_PROMPT

    log_lines = [
        f"[AI Security Blade] Initializing OWASP Top 10 for LLM:2025 audit ({engine_meta.get('tool_engine', 'AI Security Engine')}) for {repo} ({branch})...",
        f"[AI Security Blade] Inspecting prompts, RAG retrieval flows, LangChain/LlamaIndex agents, and model completions...",
        f"[AI Security Blade] Checking for prompt injection, insecure output execution sinks, and unbounded tool agency...",
        f"[AI Security Blade] Auditing against dynamic database AI safety checklists...",
    ]

    # 2. Fetch dynamic database checklists for ai_security_agent
    db_checklists = await fetch_checklists_from_db("ai_security_agent")

    # 3. Execute AI security scan
    raw_findings = await execute_ai_security_scan(workspace)
    processed_findings = []

    for f in raw_findings:
        sev = (f.get("severity") or "MEDIUM").upper()
        has_local_code = bool(f.get("codeSnippet") and f.get("filePath"))
        is_exploitable = sev in ("CRITICAL", "HIGH") and has_local_code
        v_status = "Confirmed from supplied evidence" if is_exploitable else "Needs runtime verification"

        mapped_f = map_finding_to_checklists(f, db_checklists)

        actual_file = mapped_f.get("filePath") or mapped_f.get("file_path") or ""
        actual_line = str(mapped_f.get("lineNumber") or (mapped_f.get("affectedComponent", "").split(":")[-1] if ":" in str(mapped_f.get("affectedComponent", "")) else "1"))

        mapped_f["agent"] = "ai_security_agent"
        mapped_f["module"] = "AI_SECURITY"
        mapped_f["verification_status"] = v_status
        mapped_f["status"] = "Confirmed" if is_exploitable else "Needs Verification"
        mapped_f["confidence"] = "High" if is_exploitable else "Medium"
        mapped_f["file_path"] = actual_file
        mapped_f["location"] = {
            "file": actual_file,
            "lines": actual_line,
        }
        mapped_f["evidence"] = mapped_f.get("codeSnippet") or "AI / GenAI pattern matched in source tree."
        mapped_f["attack_scenario"] = (
            f"Adversary manipulates input or prompt context at {actual_file}:{actual_line}, "
            f"triggering unauthorized behavior, unintended tool invocation, or insecure output sink execution."
        )
        mapped_f["impact"] = mapped_f.get("description") or "LLM compromise, data poisoning, or unauthorized autonomous agent actions."
        mapped_f["remediation"] = mapped_f.get("remediationGuidance") or "Enforce input sanitization, structural prompt delimiters, schema parsing, and Human-in-the-Loop gates."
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
                    "agent": "ai_security_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Violated - AI Safety Risk Flagged",
                    "finding_count": len(violating),
                    "finding_ids": [f["id"] for f in violating],
                    "reason": f"Discovered {len(violating)} GenAI flaw(s) violating control '{chk['title']}'."
                })
            else:
                checklist_audit.append({
                    "agent": "ai_security_agent",
                    "category": chk["title"],
                    "checklist_code": chk["code"],
                    "status": "Reviewed - No issue found",
                    "reason": "AI pipeline inspected; zero unescaped prompts or insecure execution sinks detected for this control."
                })

    log_lines.append(
        f"[AI Security Blade] Audit complete: {confirmed_count} confirmed AI safety issues, "
        f"{len(validated_findings)} total findings. Audited against {len(db_checklists)} checklists."
    )

    return {
        "completed_agents": ["ai_security_agent"],
        "findings": validated_findings,
        "checklist_audits": checklist_audit,
        "messages": [AIMessage(content="\n".join(log_lines))],
    }
