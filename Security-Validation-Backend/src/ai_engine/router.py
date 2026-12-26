import asyncio
import uuid
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, HTTPException
from pydantic import BaseModel, Field
from src.ai_engine.harness import build_orchestrator
from src.ai_engine.agents.supervisor.router import normalize_agent_name, AVAILABLE_WORKER_AGENTS

router = APIRouter()
orchestrator_graph = build_orchestrator()

# In-memory scan store for REST polling
scan_results_cache: Dict[str, Dict[str, Any]] = {}


class ScanTriggerPayload(BaseModel):
    project_id: Optional[str] = None
    repo_url: str = Field(default="https://gitlab.sentinel.local/rpa/match.git")
    branch: str = Field(default="main")
    selected_agents: List[str] = Field(default_factory=lambda: ["sast", "dast", "sca", "secrets", "iac"])
    compliance_suite: List[str] = Field(default_factory=lambda: ["PCI-4.0", "NIST", "SOC2"])
    gate_threshold: float = Field(default=7.0)


@router.get("/agents")
async def list_available_agents():
    """
    Returns the catalog of registered AppSec worker agents.
    """
    return {
        "supervisor": {
            "name": "Central Multi-Agent Supervisor",
            "role": "Orchestrates execution graph and routes dynamically based on payload",
        },
        "agents": [
            {
                "id": "sast_agent",
                "code": "SAST",
                "name": "Static Application Security Testing",
                "description": "Scans code AST for SQLi, XSS, Insecure Deserialization, SSRF, and CWE violations",
                "engine": "SonarQube Enterprise + Semgrep AST Engine",
            },
            {
                "id": "sca_agent",
                "code": "SCA",
                "name": "Software Composition Analysis",
                "description": "Audits open source dependencies, SBOM, and CVEs across package manifests",
                "engine": "Trivy + Grype CycloneDX SBOM Verifier",
            },
            {
                "id": "dast_agent",
                "code": "DAST",
                "name": "Dynamic Application Security Testing",
                "description": "Fuzzes ingress APIs, GraphQL introspection, CORS policies, and security headers",
                "engine": "OWASP ZAP + Sentinel Micro-Fuzzer",
            },
            {
                "id": "secrets_agent",
                "code": "SECRETS",
                "name": "Secret Leakage & Token Entropy Scanner",
                "description": "Zero-tolerance detection for AWS keys, GitLab/GitHub tokens, and private keys",
                "engine": "GitLeaks Deep Scan + Shannon Entropy Analyzer",
            },
            {
                "id": "iac_agent",
                "code": "IAC",
                "name": "Cloud & IaC Misconfiguration Guard",
                "description": "Verifies Kubernetes manifests, Dockerfiles, and Terraform against CIS Benchmarks",
                "engine": "Checkov + Terraform Compliance Engine",
            },
            {
                "id": "delta_gate_agent",
                "code": "GATE",
                "name": "Delta Gate Aggregator & Arbiter",
                "description": "Aggregates findings, computes compliance scores, and evaluates blocking gate threshold",
                "engine": "Sentinel Governance & Attestation Compiler",
            },
        ]
    }


from src.ai_engine.evals.benchmark_runner import run_benchmark_evaluations

@router.get("/evals/summary")
async def get_evals_summary():
    """
    Returns latest benchmark metrics and quality gate posture.
    """
    return await run_benchmark_evaluations()


@router.post("/evals/run")
async def trigger_evals_run():
    """
    Triggers automated golden benchmark evaluations across AppSec detection engines.
    """
    return await run_benchmark_evaluations()


@router.post("/scan")
async def trigger_scan_rest(payload: ScanTriggerPayload):
    """
    REST endpoint to execute the LangGraph multi-agent scan synchronously or return full findings.
    """
    scan_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"

    # Normalize agent names
    normalized_agents = [normalize_agent_name(a) for a in payload.selected_agents]
    valid_agents = [a for a in normalized_agents if a in AVAILABLE_WORKER_AGENTS]
    if not valid_agents:
        valid_agents = AVAILABLE_WORKER_AGENTS

    initial_state = {
        "repo_url": payload.repo_url,
        "branch": payload.branch,
        "project_id": payload.project_id,
        "selected_agents": valid_agents,
        "completed_agents": [],
        "next": "",
        "messages": [],
        "findings": [],
        "final_report": {},
        "compliance_suite": payload.compliance_suite,
        "gate_threshold": payload.gate_threshold,
    }

    try:
        final_state = await orchestrator_graph.ainvoke(initial_state)
        report = final_state.get("final_report", {})
        findings = final_state.get("findings", [])

        result = {
            "scan_id": scan_id,
            "status": "COMPLETED",
            "project_id": payload.project_id,
            "repo_url": payload.repo_url,
            "branch": payload.branch,
            "completed_agents": final_state.get("completed_agents", []),
            "total_findings": len(findings),
            "findings": findings,
            "report": report,
        }
        scan_results_cache[scan_id] = result
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"AI Agent Orchestration failed: {str(e)}")


@router.get("/scan/{scan_id}")
async def get_scan_status(scan_id: str):
    """
    Retrieves the execution status and report for a given scan ID.
    """
    if scan_id in scan_results_cache:
        return scan_results_cache[scan_id]
    raise HTTPException(status_code=404, detail="Scan reference not found")


@router.websocket("/ws/scan/{scan_id}")
async def live_scan_endpoint(websocket: WebSocket, scan_id: str):
    """
    WebSocket endpoint that triggers the LangGraph Orchestrator
    and streams real-time execution events, VT100 logs, and findings back to the UI.
    """
    await websocket.accept()
    try:
        payload = await websocket.receive_json()

        raw_agents = payload.get("selected_agents", ["sast", "dast", "sca", "secrets", "iac"])
        normalized_agents = [normalize_agent_name(a) for a in raw_agents]
        valid_agents = [a for a in normalized_agents if a in AVAILABLE_WORKER_AGENTS]
        if not valid_agents:
            valid_agents = AVAILABLE_WORKER_AGENTS

        initial_state = {
            "repo_url": payload.get("repo_url", "https://gitlab.sentinel.local/rpa/match.git"),
            "branch": payload.get("branch", "main"),
            "project_id": payload.get("project_id"),
            "selected_agents": valid_agents,
            "completed_agents": [],
            "next": "",
            "messages": [],
            "findings": [],
            "final_report": {},
            "compliance_suite": payload.get("compliance_suite", ["PCI-4.0", "NIST", "SOC2"]),
            "gate_threshold": float(payload.get("gate_threshold", 7.0)),
        }

        # Run the LangGraph multi-agent workflow and stream incremental updates
        async for output in orchestrator_graph.astream(initial_state):
            for node_name, state_update in output.items():
                
                # Notify UI of phase change
                if node_name != "supervisor":
                    await websocket.send_json({
                        "type": "PHASE_CHANGE",
                        "active_agent": node_name,
                    })

                # Stream stdout / VT100 terminal logs line-by-line
                messages = state_update.get("messages", [])
                if messages:
                    last_msg = messages[-1]
                    content = last_msg.content if hasattr(last_msg, "content") else str(last_msg)
                    for line in content.split("\n"):
                        if line.strip():
                            await websocket.send_json({
                                "type": "STDOUT_LOG",
                                "log": line,
                            })
                            await asyncio.sleep(0.15)

                # Stream incremental findings as each agent finishes
                if "findings" in state_update and state_update["findings"]:
                    await websocket.send_json({
                        "type": "FINDINGS_UPDATE",
                        "agent": node_name,
                        "findings": state_update["findings"],
                    })

                # Stream the final attestation report if generated
                if "final_report" in state_update and state_update["final_report"]:
                    await websocket.send_json({
                        "type": "FINAL_REPORT",
                        "report": state_update["final_report"],
                    })

        await websocket.send_json({
            "type": "SCAN_COMPLETE",
            "scan_id": scan_id,
            "status": "Finished processing.",
        })
        await websocket.close()

    except WebSocketDisconnect:
        print(f"Client disconnected from scan stream {scan_id}")
    except Exception as e:
        print(f"Error in websocket stream: {str(e)}")
        try:
            await websocket.send_json({"type": "ERROR", "message": str(e)})
            await websocket.close(code=1011)
        except:
            pass
