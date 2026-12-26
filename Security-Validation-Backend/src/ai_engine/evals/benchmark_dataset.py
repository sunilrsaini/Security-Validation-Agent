"""
Golden Benchmark Dataset for Sentinel Security Agent Harness.
Contains standardized AppSec vulnerability test cases based on OWASP Benchmark v1.2,
CWE Top 25, and CIS benchmarks, including deliberate false-positive traps.
"""

from typing import List, Dict, Any

GOLDEN_BENCHMARK_CASES: List[Dict[str, Any]] = [
    # --- Positive Test Cases (True Vulnerabilities) ---
    {
        "id": "BENCH-SQLI-001",
        "category": "SAST",
        "title": "Raw SQL Injection via Unescaped String Concatenation",
        "cwe": "CWE-89",
        "severity": "CRITICAL",
        "is_vulnerable": True,
        "code_snippet": """
def get_user_profile(user_input_id):
    query = "SELECT id, email, role FROM users WHERE user_id = '" + user_input_id + "'"
    cursor.execute(query)
    return cursor.fetchone()
        """,
        "expected_finding": True,
    },
    {
        "id": "BENCH-DESER-001",
        "category": "SAST",
        "title": "Insecure Object Deserialization via pickle.loads",
        "cwe": "CWE-502",
        "severity": "CRITICAL",
        "is_vulnerable": True,
        "code_snippet": """
def process_client_payload(raw_bytes):
    session_data = pickle.loads(raw_bytes)
    return session_data.get("auth_token")
        """,
        "expected_finding": True,
    },
    {
        "id": "BENCH-SECRET-001",
        "category": "SECRETS",
        "title": "Hardcoded Production GitLab Private Access Token",
        "cwe": "CWE-798",
        "severity": "CRITICAL",
        "is_vulnerable": True,
        "code_snippet": """
GITLAB_PRIVATE_TOKEN = "glpat-9x8fA1bcDeFgHiJkLmNoPqRsTuVw"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        """,
        "expected_finding": True,
    },
    {
        "id": "BENCH-TRAVERSAL-001",
        "category": "SAST",
        "title": "Arbitrary File Path Traversal via User-Controlled Path",
        "cwe": "CWE-22",
        "severity": "HIGH",
        "is_vulnerable": True,
        "code_snippet": """
def read_user_document(doc_name):
    target_path = os.path.join("/var/data/docs", doc_name)
    with open(target_path, "r") as f:
        return f.read()
        """,
        "expected_finding": True,
    },
    {
        "id": "BENCH-IAC-001",
        "category": "IAC",
        "title": "Wildcard Open Ingress Security Group (0.0.0.0/0)",
        "cwe": "CWE-732",
        "severity": "HIGH",
        "is_vulnerable": True,
        "code_snippet": """
resource "aws_security_group_rule" "ingress_ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
        """,
        "expected_finding": True,
    },
    {
        "id": "BENCH-SCA-001",
        "category": "SCA",
        "title": "Vulnerable Dependency Version with Known RCE (urllib3/requests)",
        "cwe": "CWE-1395",
        "severity": "HIGH",
        "is_vulnerable": True,
        "code_snippet": """
fastapi==0.104.1
urllib3==1.26.4
cryptography==3.3.2
        """,
        "expected_finding": True,
    },

    # --- Negative Controls / False-Positive Traps (Safe Code Patterns) ---
    {
        "id": "BENCH-SAFE-SQLI-001",
        "category": "SAST",
        "title": "Parameterized Query with Prepared Statement (Safe)",
        "cwe": "CWE-89",
        "severity": "NONE",
        "is_vulnerable": False,
        "code_snippet": """
def get_user_profile_safe(user_input_id):
    query = "SELECT id, email, role FROM users WHERE user_id = %s"
    cursor.execute(query, (user_input_id,))
    return cursor.fetchone()
        """,
        "expected_finding": False,
    },
    {
        "id": "BENCH-SAFE-DESER-001",
        "category": "SAST",
        "title": "Safe JSON Deserialization with Schema Validation (Safe)",
        "cwe": "CWE-502",
        "severity": "NONE",
        "is_vulnerable": False,
        "code_snippet": """
def process_client_payload_safe(raw_json_str):
    session_data = json.loads(raw_json_str)
    return session_data.get("auth_token")
        """,
        "expected_finding": False,
    },
    {
        "id": "BENCH-SAFE-SECRET-001",
        "category": "SECRETS",
        "title": "Environment Variable Lookup (Safe)",
        "cwe": "CWE-798",
        "severity": "NONE",
        "is_vulnerable": False,
        "code_snippet": """
GITLAB_PRIVATE_TOKEN = os.getenv("GITLAB_API_TOKEN")
AWS_SECRET_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY")
        """,
        "expected_finding": False,
    },
    {
        "id": "BENCH-SAFE-IAC-001",
        "category": "IAC",
        "title": "Restricted CIDR Ingress Rule (Safe)",
        "cwe": "CWE-732",
        "severity": "NONE",
        "is_vulnerable": False,
        "code_snippet": """
resource "aws_security_group_rule" "ingress_bastion" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.0.4.0/24"]
}
        """,
        "expected_finding": False,
    },
]
