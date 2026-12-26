"""
Supervisor Node: Central Multi-Agent Orchestrator and Dynamic Router.
Reads requested agents from the execution payload, normalizes agent identifiers,
and routes deterministically to the next required worker before invoking Delta Gate.
"""

from typing import Dict, Any, List
from src.ai_engine.state import ValidationState

AGENT_NAME_MAP = {
    "sast": "sast_agent",
    "sast_agent": "sast_agent",
    "sca": "sca_agent",
    "sca_agent": "sca_agent",
    "dast": "dast_agent",
    "dast_agent": "dast_agent",
    "secrets": "secrets_agent",
    "secrets_agent": "secrets_agent",
    "secret": "secrets_agent",
    "iac": "iac_agent",
    "iac_agent": "iac_agent",
    "cloud": "iac_agent",
    "ai_security": "ai_security_agent",
    "ai_security_agent": "ai_security_agent",
    "ai": "ai_security_agent",
    "llm": "ai_security_agent",
    "privacy": "privacy_agent",
    "privacy_agent": "privacy_agent",
    "gdpr": "privacy_agent",
    "container": "container_agent",
    "container_agent": "container_agent",
    "docker": "container_agent",
    "oci": "container_agent",
    "api_contract": "api_contract_agent",
    "api_contract_agent": "api_contract_agent",
    "api": "api_contract_agent",
    "openapi": "api_contract_agent",
}

AVAILABLE_WORKER_AGENTS = [
    "sast_agent",
    "sca_agent",
    "dast_agent",
    "secrets_agent",
    "iac_agent",
    "ai_security_agent",
    "privacy_agent",
    "container_agent",
    "api_contract_agent",
]


def normalize_agent_name(name: str) -> str:
    clean = str(name).strip().lower()
    return AGENT_NAME_MAP.get(clean, clean)


def get_normalized_selected_agents(raw_selected: Any) -> List[str]:
    """Resolves and normalizes the list of requested AppSec blades."""
    if isinstance(raw_selected, dict):
        raw_selected = [k for k, v in raw_selected.items() if v]

    selected: List[str] = []
    if raw_selected:
        for item in raw_selected:
            norm = normalize_agent_name(item)
            if norm in AVAILABLE_WORKER_AGENTS and norm not in selected:
                selected.append(norm)

    if not selected:
        selected = list(AVAILABLE_WORKER_AGENTS)

    return selected


def route_parallel_blades(state: ValidationState) -> List[str]:
    """
    Returns the list of specialized worker blades to execute concurrently.
    Used by LangGraph conditional edges for Fan-Out parallel execution.
    """
    selected = state.get("selected_agents") or list(AVAILABLE_WORKER_AGENTS)
    valid_selected = [a for a in selected if a in AVAILABLE_WORKER_AGENTS]
    return valid_selected if valid_selected else list(AVAILABLE_WORKER_AGENTS)


def supervisor_node(state: ValidationState) -> Dict[str, Any]:
    """
    Deterministic Supervisor Node.
    Inspects 'selected_agents' and prepares the concurrent fan-out execution list.
    Enforces Zero-Trust isolation by routing only to requested verification blades.
    """
    raw_selected = state.get("selected_agents", [])
    selected = get_normalized_selected_agents(raw_selected)

    return {
        "selected_agents": selected,
        "next": "parallel_blades",
    }
