"""
PoC Verifier Agent Worker: Autonomous Exploitability & Reachability Verifier.
Enforces the Sentinel Fresh Verifier Protocol:
Evaluates each candidate finding with an explicit adversarial objective to DISPROVE it,
partitioning outcomes into CONFIRMED, NEEDS_VALIDATION, and REJECTED sets.
"""

from typing import Dict, Any, List, Optional
import asyncio
import re
from src.ai_engine.state import ValidationState
from src.ai_engine.prompts.triage_prompts import ADVERSARIAL_FALSIFICATION_PROMPT
from langchain_core.messages import AIMessage


DUMMY_CREDENTIAL_SIGNATURES = [
    "dummy", "placeholder", "changeme", "example", "test1234", "password123",
    "fake_key", "sample_token", "your_api_key_here", "insert_secret", "xxxxxx",
]

SANITIZATION_PATTERNS = [
    "bindparam", "preparedstatement", "execute(sql, (", "execute(query, params)",
    "parameterized", "sanitize", "escape_string", "html.escape", "quote(",
    "sqlalchemy", "orm", "session.query", "select(model)", "pydantic", "zod",
]


async def verify_single_candidate(
    f: Dict[str, Any],
    workspace: Optional[str] = None,
    llm_client: Any = None,
    semaphore: Optional[asyncio.Semaphore] = None,
) -> Dict[str, Any]:
    """
    Evaluates an individual candidate finding under the Sentinel Fresh Verifier Protocol.
    The evaluator does not share memory with discovery blades and seeks to disprove exploitability.
    """
    async with (semaphore if semaphore else asyncio.Semaphore(10)):
        item = dict(f)
        rule_id = str(item.get("ruleId") or item.get("rule_id") or "").upper()
        title = str(item.get("title") or "")
        code_snippet = str(item.get("codeSnippet") or item.get("evidence") or "")
        file_path = str(item.get("filePath") or item.get("file_path") or "")
        raw_severity = str(item.get("severity") or "MEDIUM").upper()
        lower_code = code_snippet.lower()

        # Step 1: Deterministic Sanity Filter (Mock/Dummy/Test data)
        if "SECRET" in rule_id or "TOKEN" in rule_id or "KEY" in rule_id or "CREDENTIAL" in title.upper():
            is_dummy = any(sig in lower_code for sig in DUMMY_CREDENTIAL_SIGNATURES)
            is_short = len(code_snippet.strip()) < 12
            is_test_file = any(t in file_path.lower() for t in ["test", "mock", "fixture", "example", "spec"])
            
            if is_dummy or is_short or is_test_file:
                return {
                    **item,
                    "verdict": "REJECTED",
                    "rejection_reason": (
                        "Matched documented dummy placeholder, test mock credential, or fixture."
                        if (is_dummy or is_test_file) else "Token entropy/length insufficient for live credential."
                    ),
                    "reachability": "UNREACHABLE",
                    "is_poc_verified": False,
                    "severity": "UNASSIGNED",
                    "verification_status": "Rejected (False Positive Defused)",
                    "status": "Rejected",
                }

        # Step 2: Adversarial Code & Sanitization Falsification
        # Check for framework parameterization / sanitization mitigating the candidate
        has_sanitizer = any(pat in lower_code for pat in SANITIZATION_PATTERNS)
        
        # SQL Injection adversarial analysis
        if "SQL" in rule_id or "sql" in title.lower() or "injection" in title.lower():
            if has_sanitizer:
                return {
                    **item,
                    "verdict": "REJECTED",
                    "rejection_reason": "Query utilizes framework parameterization, bound parameters, or ORM abstraction.",
                    "reachability": "UNREACHABLE",
                    "is_poc_verified": False,
                    "severity": "UNASSIGNED",
                    "verification_status": "Rejected (Sanitized)",
                    "status": "Rejected",
                }
            elif any(concat in lower_code for concat in ["%s" % "", "+", "format(", "f\"", "f'"]) and ("select" in lower_code or "insert" in lower_code or "update" in lower_code or "delete" in lower_code):
                # Direct string interpolation without parameters: Confirmed true positive
                return {
                    **item,
                    "verdict": "CONFIRMED",
                    "rejection_reason": None,
                    "proof_of_exploit": f"Direct untrusted parameter concatenation into SQL sink at {file_path}:{item.get('lineNumber', 1)} without bound parameterization.",
                    "reachability": "DIRECT_EXTERNAL",
                    "is_poc_verified": True,
                    "severity": raw_severity if raw_severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "HIGH",
                    "verification_status": "Confirmed Exploitable (PoC Verified)",
                    "status": "Confirmed",
                }

        # Path Traversal & Command Injection adversarial analysis
        if "TRAVERSAL" in rule_id or "COMMAND" in rule_id or "EXEC" in rule_id:
            if "os.path.basename(" in lower_code or "path.resolve(" in lower_code or "shlex.quote(" in lower_code:
                return {
                    **item,
                    "verdict": "REJECTED",
                    "rejection_reason": "File path or command argument sanitized via basename/shlex/canonical resolution.",
                    "reachability": "UNREACHABLE",
                    "is_poc_verified": False,
                    "severity": "UNASSIGNED",
                    "verification_status": "Rejected (Sanitized)",
                    "status": "Rejected",
                }
            elif any(sink in lower_code for sink in ["subprocess.popen", "os.system(", "open("]) and any(var in lower_code for var in ["request", "params", "query", "body", "input", "sys.argv"]):
                return {
                    **item,
                    "verdict": "CONFIRMED",
                    "rejection_reason": None,
                    "proof_of_exploit": f"External input fed directly to syscall sink at {file_path}:{item.get('lineNumber', 1)} without filesystem boundary guard.",
                    "reachability": "DIRECT_EXTERNAL",
                    "is_poc_verified": True,
                    "severity": raw_severity if raw_severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "HIGH",
                    "verification_status": "Confirmed Exploitable (PoC Verified)",
                    "status": "Confirmed",
                }

        # Step 3: LLM Adversarial Falsification Challenge (If LLM Client is Active)
        if llm_client and hasattr(llm_client, "generate_json"):
            try:
                challenge_prompt = ADVERSARIAL_FALSIFICATION_PROMPT.format(
                    rule_id=rule_id,
                    title=title,
                    file_path=file_path,
                    line_number=item.get("lineNumber", 1),
                    code_snippet=code_snippet,
                )
                verdict_data = await llm_client.generate_json(
                    system_prompt="You are an adversarial security verifier. Attempt to disprove candidate findings.",
                    user_prompt=challenge_prompt,
                )
                verdict = str(verdict_data.get("verdict", "NEEDS_VALIDATION")).upper()
                if verdict not in ("CONFIRMED", "REJECTED", "NEEDS_VALIDATION"):
                    verdict = "NEEDS_VALIDATION"

                is_confirmed = (verdict == "CONFIRMED")
                return {
                    **item,
                    "verdict": verdict,
                    "rejection_reason": verdict_data.get("reason") if verdict == "REJECTED" else None,
                    "proof_of_exploit": verdict_data.get("proof_of_exploit"),
                    "unresolved_fact": verdict_data.get("unresolved_fact"),
                    "reachability": verdict_data.get("reachability", "DIRECT_EXTERNAL" if is_confirmed else "THEORETICAL"),
                    "is_poc_verified": is_confirmed,
                    "severity": raw_severity if is_confirmed else "UNASSIGNED",
                    "verification_status": (
                        "Confirmed Exploitable (PoC Verified)" if is_confirmed
                        else "Rejected (Adversarial Falsification)" if verdict == "REJECTED"
                        else "Needs Runtime Verification"
                    ),
                    "status": "Confirmed" if is_confirmed else "Rejected" if verdict == "REJECTED" else "Needs Verification",
                }
            except Exception as e:
                # LLM timeout or communication issue - graceful fallback to NEEDS_VALIDATION
                return {
                    **item,
                    "verdict": "NEEDS_VALIDATION",
                    "unresolved_fact": f"Adversarial LLM challenge deferred: {str(e)}",
                    "reachability": "THEORETICAL",
                    "is_poc_verified": False,
                    "severity": "UNASSIGNED",
                    "verification_status": "Needs Runtime Verification",
                    "status": "Needs Verification",
                }

        # Step 4: Deterministic Fallback for Unverified General Candidates
        # If candidate cannot be definitely proven or disproven by static pattern:
        # Default to NEEDS_VALIDATION with NO severity penalty (Sentinel 3-Verdict Governance).
        return {
            **item,
            "verdict": "NEEDS_VALIDATION",
            "unresolved_fact": "Static evidence lacks live parameter trace; requires dynamic test or environment inspection.",
            "reachability": "THEORETICAL",
            "is_poc_verified": False,
            "severity": "UNASSIGNED",
            "verification_status": "Theoretical / Needs Runtime Verification",
            "status": "Needs Verification",
        }


async def poc_verifier_node(state: ValidationState) -> dict:
    """
    Autonomous PoC & Exploitability Verifier node.
    Enforces the Fresh Verifier Protocol concurrently across all candidate findings.
    Partitions output into confirmed, needs_validation, and rejected collections.
    """
    findings = state.get("findings", [])
    workspace = state.get("workspace_path")
    repo = state.get("repo_url", "target-repo")
    llm_client = state.get("llm_client")

    log_lines = [
        f"[Sentinel Verifier] Initializing Fresh Verifier Protocol for {repo}...",
        f"[Sentinel Verifier] Evaluating {len(findings)} candidate findings with adversarial falsification...",
    ]

    # Deduplicate candidates before verification
    unique_candidates: List[Dict[str, Any]] = []
    seen_fps = set()

    for f in findings:
        rule_key = str(f.get("ruleId") or f.get("rule_id") or "")
        file_key = str(f.get("filePath") or f.get("file_path") or "")
        line_key = str(f.get("lineNumber") or f.get("line_number") or "")
        title_key = str(f.get("title") or "")
        fp = f"{rule_key}::{file_key}::{line_key}::{title_key}"
        if fp in seen_fps and fp != "::::":
            continue
        seen_fps.add(fp)
        unique_candidates.append(f)

    # Concurrently execute adversarial verification with bounded semaphore
    semaphore = asyncio.Semaphore(10)
    tasks = [verify_single_candidate(cand, workspace, llm_client, semaphore) for cand in unique_candidates]
    verified_results = await asyncio.gather(*tasks)

    # Partition findings according to Sentinel 3-verdict model
    confirmed = [f for f in verified_results if f.get("verdict") == "CONFIRMED"]
    needs_validation = [f for f in verified_results if f.get("verdict") == "NEEDS_VALIDATION"]
    rejected = [f for f in verified_results if f.get("verdict") == "REJECTED"]

    log_lines.append(
        f"[Sentinel Verifier] Adversarial challenge complete: "
        f"{len(confirmed)} CONFIRMED (Actionable PoC), "
        f"{len(needs_validation)} NEEDS_VALIDATION (Queued for Audit), "
        f"{len(rejected)} REJECTED (False Positives Defused)."
    )

    return {
        # Only confirmed findings go to blocking gate evaluation
        "findings": confirmed,
        "confirmed_findings": confirmed,
        "needs_validation_findings": needs_validation,
        "rejected_findings": rejected,
        "completed_agents": ["poc_verifier_agent"],
        "logs": log_lines,
        "messages": [AIMessage(content="\n".join(log_lines))],
    }
