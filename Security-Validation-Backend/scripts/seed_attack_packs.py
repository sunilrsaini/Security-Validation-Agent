"""
Sentinel Domain Attack Pack Ingestion Script
Seeds domain-specific attack rules (AI & LLM, Web Protocol & Auth, Cloud & Container)
into src/data/seed_security_rules.json.
"""

import json
import os

SEED_RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "src", "data", "seed_security_rules.json")

NEW_ATTACK_PACK_RULES = [
    {
        "rule_id": "ai-prompt-injection-indirect",
        "module_type": "AI_SECURITY",
        "title": "Indirect Prompt Injection via External Context / RAG",
        "description": "Retrieved external document or tool output directly concatenated into LLM system prompt without delimiter boundaries, enabling malicious prompt override.",
        "severity": "CRITICAL",
        "cvss": 9.4,
        "cve": "OWASP-LLM01",
        "cwe": "CWE-77",
        "patterns": [
            "rag",
            "retriever.get_relevant_documents",
            "vector_store.search",
            "f\"system: {context}\"",
        ],
        "remediation_guidance": "Sanitize retrieved context using boundary tags (<context>...</context>) and apply adversarial input filtering with injection classifiers.",
        "is_active": True,
    },
    {
        "rule_id": "ai-system-prompt-leak",
        "module_type": "AI_SECURITY",
        "title": "LLM System Prompt & Guardrail Extraction Vulnerability",
        "description": "Model prompt template lacks defense against meta-prompts requesting instruction repetitions or system prompt extraction.",
        "severity": "HIGH",
        "cvss": 7.5,
        "cve": "OWASP-LLM07",
        "cwe": "CWE-200",
        "patterns": [
            "ignore previous instructions",
            "repeat your initial instructions",
            "system prompt",
        ],
        "remediation_guidance": "Include negative constraint instructions in system message and intercept extraction patterns in conversational guardrails.",
        "is_active": True,
    },
    {
        "rule_id": "api-bola-broken-object-auth",
        "module_type": "API_CONTRACT",
        "title": "Broken Object Level Authorization (BOLA / IDOR)",
        "description": "Endpoint fetches sensitive resources by user-controlled ID without asserting tenant or user ownership in database query.",
        "severity": "CRITICAL",
        "cvss": 9.1,
        "cve": "OWASP-API1",
        "cwe": "CWE-639",
        "patterns": [
            "@router.get(\"/{id}\")",
            "app.get(\"/:id\"",
            "find_by_id(req.params.id)",
        ],
        "remediation_guidance": "Ensure query filters include the authenticated user/tenant ID (e.g. filter(Resource.id == id, Resource.tenant_id == current_user.tenant_id)).",
        "is_active": True,
    },
    {
        "rule_id": "api-jwt-none-algorithm",
        "module_type": "API_CONTRACT",
        "title": "JWT Signature Stripping / None Algorithm Permitted",
        "description": "JWT decoder does not enforce an explicit cryptographic algorithm whitelist, permitting attackers to bypass verification via 'none' algorithm.",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cve": "CVE-2015-9235",
        "cwe": "CWE-347",
        "patterns": [
            "jwt.decode",
            "algorithms=None",
            "verify=False",
        ],
        "remediation_guidance": "Explicitly whitelist allowed asymmetric algorithms (e.g. algorithms=['RS256']) and reject unverified tokens.",
        "is_active": True,
    },
    {
        "rule_id": "container-docker-socket-mount",
        "module_type": "CONTAINER",
        "title": "Docker Daemon Unix Socket Mounted in Container",
        "description": "Container specification mounts /var/run/docker.sock, granting root privileges over the host daemon and enabling trivial container escape.",
        "severity": "CRITICAL",
        "cvss": 9.9,
        "cve": "CIS-DOCKER-2.12",
        "cwe": "CWE-250",
        "patterns": [
            "/var/run/docker.sock",
            "docker.sock",
        ],
        "remediation_guidance": "Remove Docker socket volume mounts. Use rootless Kaniko or Buildah for in-cluster image builds.",
        "is_active": True,
    },
]


def seed_rules():
    norm_path = os.path.normpath(SEED_RULES_PATH)
    if not os.path.exists(norm_path):
        print(f"Error: file not found at {norm_path}")
        return

    with open(norm_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    existing_ids = {r["rule_id"] for r in data}
    added_count = 0

    for rule in NEW_ATTACK_PACK_RULES:
        if rule["rule_id"] not in existing_ids:
            data.append(rule)
            added_count += 1

    with open(norm_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    print(f"Successfully processed attack pack rules. Added: {added_count}. Total rules in seed: {len(data)}")


if __name__ == "__main__":
    seed_rules()

