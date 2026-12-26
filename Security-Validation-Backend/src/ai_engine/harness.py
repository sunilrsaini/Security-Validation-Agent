"""
Central Agent Harness & LangGraph Multi-Agent Orchestrator.
Wires together the Preflight Ingestion node, Central Supervisor, all specialized worker blades
(SAST, SCA, DAST, Secrets, IaC), and the Delta Gate Governance Aggregator.
"""

from langgraph.graph import StateGraph, END
from src.ai_engine.state import ValidationState
from src.ai_engine.agents.preflight.node import preflight_node
from src.ai_engine.agents.supervisor.router import (
    supervisor_node,
    route_parallel_blades,
    AVAILABLE_WORKER_AGENTS,
)
from src.ai_engine.agents.sast_agent.node import sast_agent_node
from src.ai_engine.agents.sca_agent.node import sca_agent_node
from src.ai_engine.agents.dast_agent.node import dast_agent_node
from src.ai_engine.agents.secrets_agent.node import secrets_agent_node
from src.ai_engine.agents.iac_agent.node import iac_agent_node
from src.ai_engine.agents.ai_security_agent.node import ai_security_agent_node
from src.ai_engine.agents.privacy_agent.node import privacy_agent_node
from src.ai_engine.agents.container_agent.node import container_agent_node
from src.ai_engine.agents.api_contract_agent.node import api_contract_agent_node
from src.ai_engine.agents.segregator_agent.node import response_segregator_node
from src.ai_engine.agents.poc_verifier_agent.node import poc_verifier_node
from src.ai_engine.agents.delta_gate_agent.node import delta_gate_node


def build_orchestrator():
    """
    Builds the central Agent Harness using LangGraph StateGraph.
    Enforces high-performance parallel blade execution driven by the selected_agents payload,
    followed by Response Segregator, Autonomous PoC Verification, and Delta Gate Attestation.
    """
    workflow = StateGraph(ValidationState)

    # 1. Register all nodes in the Multi-Agent system (14-Node Arsenal)
    workflow.add_node("preflight_node", preflight_node)
    workflow.add_node("supervisor", supervisor_node)

    # Specialized AppSec Worker Blades
    workflow.add_node("sast_agent", sast_agent_node)
    workflow.add_node("sca_agent", sca_agent_node)
    workflow.add_node("dast_agent", dast_agent_node)
    workflow.add_node("secrets_agent", secrets_agent_node)
    workflow.add_node("iac_agent", iac_agent_node)
    workflow.add_node("ai_security_agent", ai_security_agent_node)
    workflow.add_node("privacy_agent", privacy_agent_node)
    workflow.add_node("container_agent", container_agent_node)
    workflow.add_node("api_contract_agent", api_contract_agent_node)

    # Aggregation & Verification Blades
    workflow.add_node("segregator_agent", response_segregator_node)
    workflow.add_node("poc_verifier_agent", poc_verifier_node)
    workflow.add_node("delta_gate_agent", delta_gate_node)

    # 2. Define workflow transitions
    # Preflight sets up the workspace sandbox and hands off to Supervisor
    workflow.set_entry_point("preflight_node")
    workflow.add_edge("preflight_node", "supervisor")

    # Supervisor fans out concurrently to all requested worker blades in parallel
    workflow.add_conditional_edges("supervisor", route_parallel_blades, AVAILABLE_WORKER_AGENTS)

    # All worker blades fan in concurrently to Response Segregator
    for agent in AVAILABLE_WORKER_AGENTS:
        workflow.add_edge(agent, "segregator_agent")

    # Response Segregator feeds normalized findings to Autonomous PoC Verifier
    workflow.add_edge("segregator_agent", "poc_verifier_agent")

    # PoC Verifier feeds verified findings to Delta Gate Decision Arbiter
    workflow.add_edge("poc_verifier_agent", "delta_gate_agent")

    # Delta Gate completes the workflow with the signed Attestation Report
    workflow.add_edge("delta_gate_agent", END)

    return workflow.compile()
