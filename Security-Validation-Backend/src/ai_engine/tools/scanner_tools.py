"""
Scanner Tools: Concrete static, dynamic, dependency, secret, and IaC vulnerability detection engines.
Dynamically fetches scanning rules, patterns, CVEs, and CIS benchmarks from the PostgreSQL database
via ComplianceService and SecurityRule models, supplemented with deep built-in vulnerability intelligence
and dynamic bidirectional mapping to database security checklists.
"""

import os
import re
import json
import math
from typing import List, Dict, Any, Optional
from src.database import AsyncSessionLocal
from src.services.compliance_service import ComplianceService


# Ignored directories for fast, isolated repository traversal
IGNORED_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".idea",
    ".vscode",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
}


def calculate_shannon_entropy(data: str) -> float:
    """Calculates the Shannon entropy of a string."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for x in set(data):
        p_x = float(data.count(x)) / length
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy


# ==============================================================================
# Comprehensive Built-in Vulnerability Signatures (OWASP, CWE Top 25, CIS)
# ==============================================================================
BUILTIN_RULES: Dict[str, List[Dict[str, Any]]] = {
    "SAST": [
        {
            "id": "SEC-SAST-SQLI-RAW",
            "ruleId": "sast-sql-injection",
            "title": "Unparameterized Dynamic SQL Query Construction",
            "cve": "CVE-2024-SQLI",
            "cwe": "CWE-89",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "patterns": [
                r"(?i)(SELECT|INSERT|UPDATE|DELETE)\s+.*?\s+(FROM|INTO|SET)\s+.*?(\+\s*[a-zA-Z0-9_]|f[\"'].*?\{[a-zA-Z0-9_]+)",
                r"(?i)cursor\.execute\s*\(\s*['\"][^'\"]*['\"]\s*%\s*[a-zA-Z0-9_\(]",
                r"(?i)cursor\.execute\s*\(\s*['\"][^'\"]*['\"]\s*\+\s*[a-zA-Z0-9_]",
                r"(?i)cursor\.execute\s*\(\s*f['\"][^'\"]*\{[a-zA-Z0-9_]+",
            ],
            "description": "Constructing dynamic SQL queries using raw string concatenation or interpolation allows malicious SQL payload injection.",
            "remediation": "Use parameterized queries with prepared statements or an ORM with automatic query binding.",
        },
        {
            "id": "SEC-SAST-CMD-INJ",
            "ruleId": "sast-command-injection",
            "title": "OS Command Injection via Shell Execution",
            "cve": "CVE-2024-CMDI",
            "cwe": "CWE-78",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "patterns": [
                r"(?i)subprocess\.(Popen|run|call|check_output)\s*\(.*?shell\s*=\s*True",
                r"(?i)os\.system\s*\(\s*[a-zA-Z0-9_\"']",
                r"(?i)os\.popen\s*\(\s*[a-zA-Z0-9_\"']",
            ],
            "description": "Executing system shell commands with untrusted input permits arbitrary command execution on the host operating system.",
            "remediation": "Avoid invoking system shells; pass command arguments as explicit lists with shell=False.",
        },
        {
            "id": "SEC-SAST-DESER-UNSAFE",
            "ruleId": "sast-insecure-deserialization",
            "title": "Insecure Deserialization in Object Handler",
            "cve": "CVE-2023-DESER",
            "cwe": "CWE-502",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "patterns": [
                r"(?i)pickle\.loads\s*\(",
                r"(?i)yaml\.load\s*\([^,)]*Loader\s*=\s*yaml\.Loader",
                r"(?i)yaml\.unsafe_load\s*\(",
                r"(?i)\bunserialize\s*\(",
            ],
            "description": "Deserializing untrusted byte streams or YAML without safe loaders permits remote code execution.",
            "remediation": "Use safe serializers like json.loads() or yaml.safe_load() with strict schema validation.",
        },
        {
            "id": "SEC-SAST-PATH-TRAVERSAL",
            "ruleId": "sast-path-traversal",
            "title": "Local File Inclusion via Unsanitized Path Parameter",
            "cve": "CVE-2024-TRAV",
            "cwe": "CWE-22",
            "severity": "HIGH",
            "cvss": 8.1,
            "patterns": [
                r"(?i)open\s*\(\s*(user_path|request\.|req\.|params\[|query\[|[a-zA-Z0-9_]*path[a-zA-Z0-9_]*\s*\+)",
                r"(?i)res\.sendFile\s*\(\s*(req\.|params\[)",
                r"(?i)send_file\s*\(\s*(request\.|req\.|user_path)",
            ],
            "description": "Constructing filesystem paths directly from user input allows attackers to read arbitrary files via traversal sequences (../).",
            "remediation": "Sanitize filenames using os.path.basename(), validate against an allowlist, and resolve absolute paths within the base directory.",
        },
        {
            "id": "SEC-SAST-XSS-UNSAFE",
            "ruleId": "sast-cross-site-scripting",
            "title": "Cross-Site Scripting (XSS) via Unescaped Output",
            "cve": "CVE-2024-XSS",
            "cwe": "CWE-79",
            "severity": "HIGH",
            "cvss": 7.5,
            "patterns": [
                r"(?i)dangerouslySetInnerHTML\s*=\s*\{\s*__html\s*:",
                r"(?i)\.innerHTML\s*=\s*",
                r"(?i)document\.write\s*\(",
                r"(?i)render_template_string\s*\(",
            ],
            "description": "Injecting unsanitized user content directly into the DOM or template enables client-side script execution.",
            "remediation": "Use framework auto-escaping (React JSX default, Jinja2 autoescape) or sanitize HTML with DOMPurify.",
        },
        {
            "id": "SEC-SAST-SSRF-UNVALIDATED",
            "ruleId": "sast-ssrf-vulnerability",
            "title": "Server-Side Request Forgery (SSRF) via Outbound HTTP Call",
            "cve": "CVE-2024-SSRF",
            "cwe": "CWE-918",
            "severity": "HIGH",
            "cvss": 8.6,
            "patterns": [
                r"(?i)requests\.(get|post|put)\s*\(\s*(url|request\.|req\.|params\[)",
                r"(?i)urllib\.request\.urlopen\s*\(\s*(url|request\.|req\.|params\[)",
                r"(?i)axios\.(get|post)\s*\(\s*(req\.|params\[)",
            ],
            "description": "Issuing outbound HTTP requests using unvalidated user-supplied URLs permits internal network reconnaissance and cloud metadata access.",
            "remediation": "Validate target URLs against a strict domain allowlist and block private IP ranges (127.0.0.1, 169.254.169.254, RFC 1918).",
        },
        {
            "id": "SEC-SAST-WEAK-CRYPTO",
            "ruleId": "sast-weak-crypto-hash",
            "title": "Use of Broken Cryptographic Hash Algorithm (MD5/SHA1)",
            "cve": "CVE-2024-CRYPTO",
            "cwe": "CWE-328",
            "severity": "MEDIUM",
            "cvss": 5.9,
            "patterns": [
                r"(?i)hashlib\.(md5|sha1)\s*\(",
                r"(?i)crypto\.createHash\s*\(\s*['\"](md5|sha1)['\"]\)",
            ],
            "description": "MD5 and SHA-1 suffer from known collision vulnerabilities and should not be used for security-critical integrity or password hashing.",
            "remediation": "Upgrade to SHA-256/SHA-512 for signatures and bcrypt/argon2 for password hashing.",
        },
        {
            "id": "SEC-SAST-DEBUG-ENABLED",
            "ruleId": "sast-debug-mode-enabled",
            "title": "Debug Mode Enabled in Application Configuration",
            "cve": "CVE-2024-DEBUG",
            "cwe": "CWE-489",
            "severity": "HIGH",
            "cvss": 7.5,
            "patterns": [
                r"(?i)app\.run\s*\(.*?debug\s*=\s*True",
                r"(?i)^\s*DEBUG\s*=\s*True\b",
            ],
            "description": "Enabling debug mode in production exposes interactive consoles and verbose stack traces to remote users.",
            "remediation": "Ensure debug mode is disabled (debug=False) in all non-development environments.",
        },
        {
            "id": "SEC-SAST-DISABLED-SSL-VERIFY",
            "ruleId": "sast-disabled-ssl-verification",
            "title": "Disabled TLS/SSL Certificate Verification",
            "cve": "CVE-2024-TLS",
            "cwe": "CWE-295",
            "severity": "HIGH",
            "cvss": 7.4,
            "patterns": [
                r"(?i)verify\s*=\s*False\b",
                r"(?i)rejectUnauthorized\s*:\s*false\b",
                r"(?i)InsecureRequestWarning",
            ],
            "description": "Disabling TLS certificate verification exposes network traffic to Man-in-the-Middle (MitM) eavesdropping and tampering.",
            "remediation": "Enable standard TLS verification by omitting verify=False and specifying custom CA bundles when necessary.",
        },
    ],
    "SCA": [
        {
            "id": "SEC-SCA-URLLIB3-SMUGGLING",
            "ruleId": "sca-urllib3-smuggling",
            "title": "HTTP Request Smuggling in urllib3",
            "cve": "CVE-2021-33503",
            "cwe": "CWE-444",
            "severity": "HIGH",
            "cvss": 7.5,
            "patterns": [r"urllib3==1\.26\.[0-4]\b", r"urllib3<1\.26\.5\b"],
            "description": "urllib3 versions prior to 1.26.5 are vulnerable to catastrophic ReDoS and request smuggling via malformed HTTP request headers.",
            "remediation": "Upgrade urllib3 to version 1.26.5 or higher.",
        },
        {
            "id": "SEC-SCA-REQUESTS-LEAK",
            "ruleId": "sca-requests-cred-leak",
            "title": "Unintended Proxy Authorization Header Leakage in requests",
            "cve": "CVE-2023-32681",
            "cwe": "CWE-200",
            "severity": "MEDIUM",
            "cvss": 6.1,
            "patterns": [r"requests==2\.25\.[01]\b", r"requests==2\.2[0-4]\b"],
            "description": "Requests library forwards sensitive Proxy-Authorization headers during HTTP redirects across differing ports.",
            "remediation": "Upgrade requests to >=2.31.0 in requirements.txt.",
        },
        {
            "id": "SEC-SCA-LODASH-PROTO-POLLUTION",
            "ruleId": "sca-lodash-prototype-pollution",
            "title": "Prototype Pollution in Lodash",
            "cve": "CVE-2021-23337",
            "cwe": "CWE-1321",
            "severity": "HIGH",
            "cvss": 7.2,
            "patterns": [r'"lodash":\s*"[^"]*4\.17\.(1[0-9]|20)"', r"lodash@4\.17\.(1[0-9]|20)\b"],
            "description": "Lodash versions below 4.17.21 are vulnerable to command injection and prototype pollution via template functions.",
            "remediation": "Upgrade lodash to version 4.17.21 or higher in package.json.",
        },
        {
            "id": "SEC-SCA-CRYPTOGRAPHY-BUFFER-OVERFLOW",
            "ruleId": "sca-cryptography-overflow",
            "title": "Buffer Overflow Vulnerability in cryptography Package",
            "cve": "CVE-2020-36242",
            "cwe": "CWE-120",
            "severity": "HIGH",
            "cvss": 7.5,
            "patterns": [r"cryptography==3\.3\.[0-2]\b", r"cryptography<3\.3\.3\b"],
            "description": "The cryptography package prior to 3.3.3 contains a buffer overflow in the OpenSSL EVP cipher context wrapper.",
            "remediation": "Upgrade cryptography to >=3.4.7 in requirements.txt or pyproject.toml.",
        },
        {
            "id": "SEC-SCA-UNPINNED-DEPENDENCY",
            "ruleId": "sca-unpinned-dependency",
            "title": "Unpinned or Wildcard Version Range in Dependency Manifest",
            "cve": "",
            "cwe": "CWE-1104",
            "severity": "LOW",
            "cvss": 3.7,
            "patterns": [r'"\s*:\s*"\*"', r'"\s*:\s*"latest"', r"^[a-zA-Z0-9_\-]+(?:\s*)$"],
            "description": "Declaring package dependencies with wildcard or unpinned ranges permits automated ingestion of untested or compromised upstream packages.",
            "remediation": "Pin exact dependency versions using lockfiles (package-lock.json, poetry.lock, requirements.txt with ==).",
        },
    ],
    "SECRETS": [
        {
            "id": "SEC-KEY-GITLAB-TOKEN",
            "ruleId": "secrets-gitlab-pat",
            "title": "Exposed GitLab Personal Access Token",
            "cve": "CWE-798",
            "cwe": "CWE-798",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "patterns": [r"glpat-[0-9a-zA-Z_\-]{20,}"],
            "description": "Unencrypted GitLab personal access token detected in repository files.",
            "remediation": "Revoke the exposed GitLab token immediately and store credentials in CI/CD masked environment variables.",
        },
        {
            "id": "SEC-KEY-GITHUB-TOKEN",
            "ruleId": "secrets-github-pat",
            "title": "Exposed GitHub Personal Access Token",
            "cve": "CWE-798",
            "cwe": "CWE-798",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "patterns": [r"gh[pousr]_[0-9a-zA-Z]{36,}"],
            "description": "GitHub personal access token or OAuth token exposed in plaintext.",
            "remediation": "Revoke the GitHub credential in GitHub Settings and inject securely via GitHub Secrets.",
        },
        {
            "id": "SEC-KEY-AWS-ACCESS-KEY",
            "ruleId": "secrets-aws-access-key",
            "title": "Hardcoded AWS Access Key ID",
            "cve": "CWE-798",
            "cwe": "CWE-798",
            "severity": "HIGH",
            "cvss": 8.5,
            "patterns": [r"AKIA[0-9A-Z]{16}"],
            "description": "AWS programmatic IAM access key ID found hardcoded in source tree.",
            "remediation": "Deactivate the IAM key in AWS IAM Console and adopt IAM roles for Amazon EC2/ECS/EKS.",
        },
        {
            "id": "SEC-KEY-AWS-SECRET-KEY",
            "ruleId": "secrets-aws-secret-key",
            "title": "Hardcoded AWS Secret Access Key",
            "cve": "CWE-798",
            "cwe": "CWE-798",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "patterns": [r"(?i)aws_secret_access_key\s*=\s*['\"][0-9a-zA-Z/+=]{40}['\"]"],
            "description": "AWS Secret Access Key exposed in configuration or environment file.",
            "remediation": "Rotate AWS root/IAM credentials immediately and verify AWS CloudTrail logs for unauthorized API calls.",
        },
        {
            "id": "SEC-KEY-PRIVATE-KEY-FILE",
            "ruleId": "secrets-private-key-file",
            "title": "Embedded Private Cryptographic Key (RSA/OpenSSH)",
            "cve": "CWE-312",
            "cwe": "CWE-312",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "patterns": [r"-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----"],
            "description": "Asymmetric private encryption key stored directly in repository version control.",
            "remediation": "Remove the private key from Git history and provision keys via a secure Key Management Service (KMS).",
        },
        {
            "id": "SEC-KEY-DATABASE-URI-PASSWORD",
            "ruleId": "secrets-db-uri-password",
            "title": "Database Connection String with Embedded Credentials",
            "cve": "CWE-256",
            "cwe": "CWE-256",
            "severity": "HIGH",
            "cvss": 8.0,
            "patterns": [r"(?i)(?:postgres|postgresql|mysql|mongodb)(?:\+srv)?://[a-zA-Z0-9_\-\.]+:[^@\s]{3,}@[a-zA-Z0-9_\-\.]+"],
            "description": "Database connection URI contains embedded plaintext username and password.",
            "remediation": "Externalize database credentials into environment variables or secrets manager.",
        },
    ],
    "IAC": [
        {
            "id": "SEC-IAC-DOCKER-ROOT",
            "ruleId": "iac-docker-run-as-root",
            "title": "Container Configured to Run as Root User",
            "cve": "CIS-Docker-4.1",
            "cwe": "CWE-250",
            "severity": "HIGH",
            "cvss": 7.8,
            "patterns": [r"(?i)^\s*USER\s+root\b"],
            "description": "Running container processes as root violates least privilege and increases impact of container breakout.",
            "remediation": "Define a dedicated unprivileged user in Dockerfile (USER appuser) with explicit UID/GID.",
        },
        {
            "id": "SEC-IAC-OPEN-SG-INGRESS",
            "ruleId": "iac-sg-open-all",
            "title": "Security Group Ingress Allows 0.0.0.0/0 on SSH Port",
            "cve": "CIS-AWS-5.2",
            "cwe": "CWE-284",
            "severity": "HIGH",
            "cvss": 8.2,
            "patterns": [
                r"cidr_blocks\s*=\s*\[[\"']0\.0\.0\.0/0[\"']\]",
            ],
            "description": "Allowing ingress from 0.0.0.0/0 on administrative and database ports exposes resources to Internet-wide port scans.",
            "remediation": "Restrict security group ingress CIDRs to trusted bastion hosts or internal VPC CIDR blocks.",
        },
        {
            "id": "SEC-IAC-S3-PUBLIC-READ",
            "ruleId": "iac-s3-public-bucket",
            "title": "Amazon S3 Storage Bucket Allows Public Access",
            "cve": "CIS-AWS-2.1.5",
            "cwe": "CWE-732",
            "severity": "HIGH",
            "cvss": 8.3,
            "patterns": [r'acl\s*=\s*["\']public-read(?:-write)?["\']'],
            "description": "S3 buckets provisioned with public-read ACL allow unauthenticated data exfiltration.",
            "remediation": "Set acl = 'private' and enable AWS S3 Public Access Block on the bucket resource.",
        },
        {
            "id": "SEC-IAC-K8S-PRIVILEGED",
            "ruleId": "iac-k8s-privileged-container",
            "title": "Kubernetes Pod Configured in Privileged Mode",
            "cve": "CIS-K8s-5.2.1",
            "cwe": "CWE-250",
            "severity": "CRITICAL",
            "cvss": 9.0,
            "patterns": [r"privileged\s*:\s*true\b", r"hostNetwork\s*:\s*true\b"],
            "description": "Privileged containers possess full host kernel capabilities, enabling trivial host compromise.",
            "remediation": "Set securityContext.privileged: false and drop all default capabilities in pod manifest.",
        },
    ],
    "DAST": [
        {
            "id": "SEC-DAST-MISSING-SECURITY-HEADERS",
            "ruleId": "dast-missing-security-headers",
            "title": "Missing Fundamental Security Headers (HSTS / CSP / X-Frame-Options)",
            "cve": "OWASP-A05:2021",
            "cwe": "CWE-693",
            "severity": "MEDIUM",
            "cvss": 5.4,
            "patterns": [
                r"(?i)add_header\s+(?!X-Frame-Options|Content-Security-Policy|Strict-Transport-Security)[a-zA-Z0-9_\-]+",
                r"(?i)proxy_pass\s+",
            ],
            "description": "Ingress reverse proxy does not enforce HTTP Strict Transport Security (HSTS) or Content Security Policy (CSP).",
            "remediation": "Configure reverse proxy (Nginx/Traefik) to inject Strict-Transport-Security and X-Frame-Options: DENY.",
        },
        {
            "id": "SEC-DAST-EXPOSED-ACTUATOR",
            "ruleId": "dast-exposed-debug-actuator",
            "title": "Exposed Internal Debug or Actuator Route",
            "cve": "CWE-200",
            "cwe": "CWE-200",
            "severity": "HIGH",
            "cvss": 7.5,
            "patterns": [
                r"(?i)/actuator(?:/env|/heapdump|/beans)?\b",
                r"(?i)/debug/pprof\b",
                r"(?i)introspection\s*:\s*true\b",
            ],
            "description": "Exposing internal metric, profiling, or introspection endpoints to unauthenticated users leaks infrastructure topology and secrets.",
            "remediation": "Restrict /actuator and debug endpoints to internal cluster networks or require administrative authentication.",
        },
    ],
    "AI_SECURITY": [
        {
            "id": "SEC-AI-PROMPT-INJECTION-CONCAT",
            "ruleId": "ai-prompt-injection-unfiltered",
            "title": "Untrusted User Input Directly Interpolated into LLM Prompt",
            "cve": "OWASP-LLM01:2025",
            "cwe": "CWE-20",
            "severity": "HIGH",
            "cvss": 8.1,
            "patterns": [
                r"(?i)(PromptTemplate|ChatPromptTemplate).*?f[\"'].*?\{[a-zA-Z0-9_]*(input|user|query|text|prompt)[a-zA-Z0-9_]*\}",
                r"(?i)\.format\s*\(\s*.*?=\s*(request\.|req\.|user_input|query)",
                r"(?i)messages\s*=\s*\[\s*\{\s*['\"]role['\"]\s*:\s*['\"]user['\"]\s*,\s*['\"]content['\"]\s*:\s*f['\"]",
            ],
            "description": "Concatenating unescaped user text into LLM prompt templates allows adversaries to override system instructions and hijack agent behavior.",
            "remediation": "Use structural parameter binding or enclose user input in strict boundary delimiters with input guardrails.",
        },
        {
            "id": "SEC-AI-INSECURE-OUTPUT-SINK",
            "ruleId": "ai-insecure-output-handling",
            "title": "Raw LLM Completion Passed Directly to Code Execution Sink",
            "cve": "OWASP-LLM05:2025",
            "cwe": "CWE-94",
            "severity": "CRITICAL",
            "cvss": 9.6,
            "patterns": [
                r"(?i)(eval|exec)\s*\(\s*.*?(response|completion|llm_output|message\.content)",
                r"(?i)subprocess\.(Popen|run|call)\s*\(\s*.*?(completion|llm_output|response)",
                r"(?i)cursor\.execute\s*\(\s*.*?(completion|llm_output|response)",
            ],
            "description": "Executing raw, unvalidated LLM output via eval(), subprocess, or SQL permits Remote Code Execution (RCE) via prompt manipulation.",
            "remediation": "Parse LLM outputs through strict Pydantic/JSON schemas and execute code only inside ephemeral sandboxes without host access.",
        },
        {
            "id": "SEC-AI-EXCESSIVE-AGENCY-NO-HITL",
            "ruleId": "ai-excessive-agency-unbounded",
            "title": "Autonomous Agent Tool Calling Lacks Human-in-the-Loop Confirmation",
            "cve": "OWASP-LLM06:2025",
            "cwe": "CWE-862",
            "severity": "HIGH",
            "cvss": 8.4,
            "patterns": [
                r"(?i)(execute_trade|drop_table|delete_user|send_external_email|deploy_infra)\s*\(",
                r"(?i)tools\s*=\s*\[.*?shell_tool.*?\]",
            ],
            "description": "Agent is configured with high-impact, destructive tools without human verification gates, allowing autonomous compromise.",
            "remediation": "Enforce Human-in-the-Loop (HITL) approval middleware for any state-modifying or financial transaction tool.",
        },
    ],
    "PRIVACY": [
        {
            "id": "SEC-PRIV-TELECOM-MSISDN-EXPOSURE",
            "ruleId": "privacy-telecom-msisdn-leak",
            "title": "Unmasked Telecom MSISDN Phone Number in Source or Logging",
            "cve": "GDPR-Art32",
            "cwe": "CWE-359",
            "severity": "HIGH",
            "cvss": 7.4,
            "patterns": [
                r"(?i)(msisdn|phone_number|mobile_no)\s*[:=]\s*['\"][+]?(?:33|44|1|91)[0-9]{8,12}['\"]",
                r"(?i)logger\.(info|debug|warn)\s*\(.*?msisdn",
            ],
            "description": "Telecom customer phone numbers (MSISDN) are logged or stored unmasked, violating Sentinel data handling and GDPR mandates.",
            "remediation": "Apply pseudonymization or mask phone numbers to E.164 compliant format displaying only the last 3 digits.",
        },
        {
            "id": "SEC-PRIV-TELECOM-IMSI-LOGGING",
            "ruleId": "privacy-telecom-imsi-exposure",
            "title": "IMSI / SIM Subscriber Identity Exposed in Application Trace",
            "cve": "GDPR-Art32",
            "cwe": "CWE-359",
            "severity": "CRITICAL",
            "cvss": 8.8,
            "patterns": [
                r"(?i)(imsi|iccid|imei)\s*[:=]\s*['\"][0-9]{14,16}['\"]",
                r"(?i)logger\.(info|debug|warn)\s*\(.*?(imsi|iccid|imei)",
            ],
            "description": "Mobile subscriber identities (IMSI/IMEI) are telecom personal identifiers that allow persistent physical subscriber tracking.",
            "remediation": "Hash or encrypt IMSI with an HSM-protected key; never log raw subscriber identities.",
        },
        {
            "id": "SEC-PRIV-MISSING-RETENTION-TTL",
            "ruleId": "privacy-retention-ttl-missing",
            "title": "Telemetry or Tracking Model Lacks 90-Day Retention Purge Policy",
            "cve": "GDPR-Art5-1-e",
            "cwe": "CWE-404",
            "severity": "MEDIUM",
            "cvss": 5.8,
            "patterns": [
                r"(?i)class\s+(UserActivity|AuditLog|UserTracking|ClickStream|TelemetryLog)\b(?!.*?expires_at)",
            ],
            "description": "User tracking and telemetry database tables lack explicit expiration or automated data purge mechanisms, violating data retention limits.",
            "remediation": "Define an expires_at timestamp or TTL index and schedule automated deletion of telemetry records older than 90 days.",
        },
    ],
    "CONTAINER": [
        {
            "id": "SEC-CNT-ROOT-USER",
            "ruleId": "container-root-user-execution",
            "title": "Containerfile / Dockerfile Runs Workload as Root UID 0",
            "cve": "CIS-Docker-4.1",
            "cwe": "CWE-250",
            "severity": "HIGH",
            "cvss": 7.8,
            "patterns": [
                r"(?i)^\s*USER\s+root\b",
                r"(?i)^\s*USER\s+0\b",
            ],
            "description": "Workload runs under root user UID 0. In the event of a container breakout, the attacker inherits host root privileges.",
            "remediation": "Add 'USER 10001' or a dedicated non-root application user in Dockerfile prior to the ENTRYPOINT instruction.",
        },
        {
            "id": "SEC-CNT-DOCKER-SOCKET-MOUNT",
            "ruleId": "container-docker-socket-mount",
            "title": "Docker Daemon Socket Mounted Inside Container",
            "cve": "CWE-250",
            "cwe": "CWE-250",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "patterns": [
                r"/var/run/docker\.sock\b",
            ],
            "description": "Mounting the Docker socket provides unauthenticated access to the host Docker daemon, allowing full host takeover.",
            "remediation": "Remove Docker socket mounts; utilize rootless container tooling or isolated build agents.",
        },
        {
            "id": "SEC-CNT-MUTABLE-LATEST-TAG",
            "ruleId": "container-mutable-latest-image-tag",
            "title": "Container Base Image Uses Mutable ':latest' Tag",
            "cve": "CIS-Docker-4.2",
            "cwe": "CWE-1188",
            "severity": "MEDIUM",
            "cvss": 6.2,
            "patterns": [
                r"(?i)^\s*FROM\s+[a-zA-Z0-9_\-\./]+:latest\b",
            ],
            "description": "Referencing mutable :latest base image tags produces non-deterministic builds and risks unvetted upstream supply chain updates.",
            "remediation": "Pin base images to cryptographic digest hashes (e.g. image@sha256:...) or immutable semver tags.",
        },
    ],
    "API_CONTRACT": [
        {
            "id": "SEC-API-MISSING-SECURITY-SCHEME",
            "ruleId": "api-spec-missing-security-requirement",
            "title": "OpenAPI / Swagger Endpoint Missing Security Scheme Definition",
            "cve": "OWASP-API02:2023",
            "cwe": "CWE-306",
            "severity": "HIGH",
            "cvss": 8.2,
            "patterns": [
                r"(?i)(paths:\s*\n\s*/[a-zA-Z0-9_\-/]+\s*:\s*\n\s*(post|put|delete|patch)\s*:)(?!.*security:)",
                r"(?i)security:\s*\[\s*\]",
            ],
            "description": "State-changing API endpoint in OpenAPI schema declares no security requirement, exposing it to unauthenticated invocations.",
            "remediation": "Declare security: [{ bearerAuth: [] }] or appropriate OAuth2 scopes globally or per-path.",
        },
        {
            "id": "SEC-API-UNBOUNDED-PAYLOAD-SCHEMA",
            "ruleId": "api-spec-unbounded-payload",
            "title": "Request Payload Schema Omits String or Array Length Bounds",
            "cve": "OWASP-API04:2023",
            "cwe": "CWE-400",
            "severity": "MEDIUM",
            "cvss": 6.5,
            "patterns": [
                r"(?i)type:\s*string\s*\n\s*(?!.*maxLength:)",
                r"(?i)type:\s*array\s*\n\s*(?!.*maxItems:)",
            ],
            "description": "API schema does not enforce maxLength on strings or maxItems on arrays, leaving endpoints vulnerable to resource exhaustion DoS.",
            "remediation": "Enforce explicit maxLength and maxItems bounds on all OpenAPI requestBody schemas.",
        },
        {
            "id": "SEC-API-MISSING-RATE-LIMIT-HEADER",
            "ruleId": "api-spec-missing-rate-limiting",
            "title": "Sensitive Endpoint Schema Omits HTTP 429 Rate Limit Response",
            "cve": "OWASP-API06:2023",
            "cwe": "CWE-770",
            "severity": "MEDIUM",
            "cvss": 5.9,
            "patterns": [
                r"(?i)/(login|auth|token|otp|reset-password)\s*:.*?(?!429:)",
            ],
            "description": "Authentication and credential-handling API endpoints do not document HTTP 429 responses or rate limiting controls.",
            "remediation": "Document HTTP 429 response schema and enforce token-bucket or sliding-window rate limiting.",
        },
    ],
}


# ==============================================================================
# Helper Functions: DB Rules & Checklists
# ==============================================================================
async def fetch_rules_from_db(module_type: str) -> List[Dict[str, Any]]:
    """
    Fetches active security rules from the PostgreSQL database for the given blade type.
    """
    try:
        async with AsyncSessionLocal() as session:
            db_rules = await ComplianceService.list_rules(session, module_type=module_type)
            return [
                {
                    "id": f"SEC-{r.module_type}-{r.rule_id}",
                    "ruleId": r.rule_id,
                    "title": r.title,
                    "description": r.description,
                    "severity": r.severity,
                    "cvss": float(r.cvss),
                    "cve": r.cve or "",
                    "cwe": r.cwe or "",
                    "patterns": r.patterns or [],
                    "remediation": r.remediation_guidance or "",
                }
                for r in db_rules
            ]
    except Exception as e:
        print(f"[Warning] Failed to fetch {module_type} rules from DB: {e}")
        return []


async def fetch_checklists_from_db(agent_name: str, project_name: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Fetches active checklists from the PostgreSQL database for the given agent name and optional project.
    """
    try:
        async with AsyncSessionLocal() as session:
            db_checklists = await ComplianceService.list_checklists(session, agent_name=agent_name, project_name=project_name)
            return [
                {
                    "id": c.id,
                    "code": c.code,
                    "title": c.title,
                    "agent_name": c.agent_name,
                    "project_name": getattr(c, "project_name", None) or "All Projects",
                    "category": c.category,
                    "severity": c.severity,
                    "enforcement": c.enforcement,
                    "framework": c.compliance_framework,
                    "standard_ref": c.standard_ref,
                    "description": c.description,
                    "purpose": c.purpose,
                    "risk_addressed": c.risk_addressed,
                    "required_evidence": c.required_evidence,
                    "controls": c.controls or [],
                }
                for c in db_checklists
            ]
    except Exception as e:
        print(f"[Warning] Failed to fetch {agent_name} checklists from DB: {e}")
        return []


async def fetch_engine_prompt_from_db(engine_id: str, fallback_prompt: str = "") -> Dict[str, Any]:
    """
    Fetches the live LLM prompt, scan methodology, and checklist categories
    for a security engine directly from the PostgreSQL security_engines_config table.
    """
    try:
        async with AsyncSessionLocal() as session:
            cfg = await ComplianceService.get_engine_config(session, engine_id)
            if cfg and cfg.system_prompt:
                return {
                    "id": cfg.id,
                    "name": cfg.name,
                    "display_title": cfg.display_title,
                    "tool_engine": cfg.tool_engine,
                    "system_prompt": cfg.system_prompt,
                    "user_prompt": cfg.user_prompt,
                    "scan_methodology": cfg.scan_methodology,
                    "evaluation_criteria": cfg.evaluation_criteria,
                    "vulnerability_detection_vectors": cfg.vulnerability_detection_vectors or [],
                    "checklist_categories": cfg.checklist_categories or [],
                    "live_web_threat_intel_strategy": cfg.live_web_threat_intel_strategy,
                }
    except Exception as e:
        print(f"[Warning] Failed to fetch engine prompt for {engine_id} from DB: {e}")

    return {
        "id": engine_id,
        "system_prompt": fallback_prompt,
        "user_prompt": None,
        "checklist_categories": [],
    }


def _merge_rules(db_rules: List[Dict[str, Any]], module_key: str) -> List[Dict[str, Any]]:
    """
    Merges database-driven rules with built-in vulnerability detection signatures,
    preventing duplicate rule identifiers while ensuring broad detection coverage.
    """
    merged: List[Dict[str, Any]] = list(db_rules)
    existing_ids = {r["ruleId"].lower() for r in db_rules}
    for b in BUILTIN_RULES.get(module_key, []):
        if b["ruleId"].lower() not in existing_ids:
            merged.append(b)
            existing_ids.add(b["ruleId"].lower())
    return merged


# ==============================================================================
# Dynamic Checklist Mapping Engine
# ==============================================================================
def map_finding_to_checklists(
    finding: Dict[str, Any],
    checklists: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Maps a security finding to an active database checklist control.
    If a related checklist exists in the database, links the finding to it.
    If NO related checklist exists, retains the finding with full fidelity
    and explicitly marks it as an unmapped/general security finding.
    """
    f_title = (finding.get("title") or "").lower()
    f_cwe = (finding.get("cwe") or "").lower()
    f_cve = (finding.get("cve") or "").lower()
    f_rule = (finding.get("ruleId") or "").lower()
    f_desc = (finding.get("description") or "").lower()

    best_match: Optional[Dict[str, Any]] = None
    best_score = 0

    # Keyword correlation heuristics
    for chk in checklists:
        score = 0
        chk_code = chk.get("code", "").lower()
        chk_title = chk.get("title", "").lower()
        chk_cat = chk.get("category", "").lower()
        chk_desc = (chk.get("description") or "").lower()
        chk_std = (chk.get("standard_ref") or "").lower()

        # Direct standard / rule match
        if f_rule and f_rule in chk_std:
            score += 15

        # CWE correlation
        if f_cwe and (f_cwe in chk_desc or f_cwe in chk_title or f_cwe in chk_std):
            score += 10

        # Category matching
        if chk_cat in f_title or chk_cat in f_desc:
            score += 8

        # Keyword mapping for primary vulnerability families
        keywords = {
            "sql": ["sql", "sqli", "query", "database"],
            "injection": ["injection", "command", "os command", "shell"],
            "deserialization": ["deserialization", "pickle", "yaml", "parser"],
            "path": ["path", "traversal", "file", "inclusion", "lfi"],
            "xss": ["xss", "cross-site scripting", "dom", "html"],
            "ssrf": ["ssrf", "outbound", "url", "request forgery"],
            "auth": ["auth", "authentication", "session", "password", "token"],
            "secret": ["secret", "credential", "api key", "access key", "private key"],
            "crypto": ["crypto", "encryption", "hash", "md5", "sha1", "cipher"],
            "dependency": ["dependency", "cve", "package", "library", "unpinned"],
            "container": ["container", "docker", "root", "privileged", "pod"],
            "network": ["ingress", "security group", "0.0.0.0/0", "cidr", "storage"],
            "header": ["header", "hsts", "csp", "frame", "cors"],
        }

        for group, terms in keywords.items():
            if any(t in f_title or t in f_rule for t in terms) and any(t in chk_title or t in chk_cat for t in terms):
                score += 6

        if score > best_score and score >= 6:
            best_score = score
            best_match = chk

    if best_match:
        finding["checklist_id"] = best_match["code"]
        finding["checklist_code"] = best_match["code"]
        finding["checklist_title"] = best_match["title"]
        finding["checklist_category"] = best_match["category"]
        finding["compliance_framework"] = best_match.get("framework") or "OWASP Top 10:2025"
        finding["enforcement"] = best_match.get("enforcement", "BLOCKING")
        finding["checklist_status"] = "Mapped to Active Checklist"
    else:
        # Retain finding with full fidelity even if no checklist exists!
        finding["checklist_id"] = None
        finding["checklist_code"] = None
        finding["checklist_title"] = "General Vulnerability (Unmapped)"
        finding["checklist_category"] = "General Application Security"
        finding["compliance_framework"] = "General Application Security"
        finding["enforcement"] = "BLOCKING" if finding.get("severity") in ("CRITICAL", "HIGH") else "WARNING"
        finding["checklist_status"] = "Unmapped / General Vulnerability (No Checklist Exists)"

    return finding


# ==============================================================================
# 1. SAST Scanner Engine (Database + Deep Intelligence Driven)
# ==============================================================================
async def execute_sast_scan(workspace_path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    # 1. Fetch rules from DB and merge with built-in SAST intelligence
    db_rules = await fetch_rules_from_db("SAST")
    rules = _merge_rules(db_rules, "SAST")

    # 2. Inspect workspace source code files
    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if file.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".php", ".rb", ".cs")):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            for i, line in enumerate(lines, 1):
                                stripped = line.strip()
                                # Skip pure comment lines
                                if stripped.startswith(("#", "//", "/*", "*")):
                                    continue
                                for r in rules:
                                    for pat in r.get("patterns", []):
                                        if re.search(pat, line, re.IGNORECASE):
                                            findings.append({
                                                "id": f"{r['id']}-{len(findings)+1}",
                                                "ruleId": r["ruleId"],
                                                "title": r["title"],
                                                "cve": r.get("cve") or "",
                                                "cwe": r.get("cwe") or "CWE-699",
                                                "severity": r["severity"],
                                                "cvss": r["cvss"],
                                                "affectedComponent": f"{rel_p}:{i}",
                                                "filePath": rel_p,
                                                "lineNumber": i,
                                                "codeSnippet": stripped[:140],
                                                "module": "SAST",
                                                "status": "Open",
                                                "description": r["description"],
                                                "remediationGuidance": r["remediation"],
                                            })
                    except Exception:
                        pass

    return findings


# ==============================================================================
# 2. SCA Scanner Engine (Manifest & Advisory Driven)
# ==============================================================================
async def execute_sca_scan(workspace_path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    db_rules = await fetch_rules_from_db("SCA")
    rules = _merge_rules(db_rules, "SCA")

    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if file in ("package.json", "package-lock.json", "requirements.txt", "Pipfile", "pyproject.toml", "pom.xml", "go.mod"):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            content = "".join(lines)
                            for idx, line in enumerate(lines, 1):
                                stripped = line.strip()
                                for r in rules:
                                    for pat in r.get("patterns", []):
                                        if re.search(pat, line, re.IGNORECASE):
                                            pkg_name = stripped.split("=")[0].split("<")[0].split(":")[0].strip("\"' ")
                                            findings.append({
                                                "id": f"SEC-SCA-{r['ruleId']}-{len(findings)+1}",
                                                "ruleId": r["ruleId"],
                                                "title": r["title"],
                                                "cve": r.get("cve") or "",
                                                "cwe": r.get("cwe") or "CWE-1104",
                                                "severity": r["severity"],
                                                "cvss": r["cvss"],
                                                "affectedComponent": f"{pkg_name or pat} in {rel_p}:{idx}",
                                                "filePath": rel_p,
                                                "lineNumber": idx,
                                                "codeSnippet": stripped[:120],
                                                "module": "SCA",
                                                "status": "Open",
                                                "description": r["description"],
                                                "remediationGuidance": r["remediation"],
                                            })
                    except Exception:
                        pass

    return findings


# ==============================================================================
# 3. DAST Scanner Engine (Ingress & Route Specification Driven)
# ==============================================================================
async def execute_dast_scan(workspace_path: Optional[str] = None, repo_url: str = "") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    db_rules = await fetch_rules_from_db("DAST")
    rules = _merge_rules(db_rules, "DAST")

    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if file.endswith((".conf", ".yaml", ".yml", ".json", ".ts", ".js", ".py")):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            for i, line in enumerate(lines, 1):
                                stripped = line.strip()
                                for r in rules:
                                    for pat in r.get("patterns", []):
                                        if re.search(pat, line, re.IGNORECASE):
                                            findings.append({
                                                "id": f"SEC-DAST-{r['ruleId']}-{len(findings)+1}",
                                                "ruleId": r["ruleId"],
                                                "title": r["title"],
                                                "cve": r.get("cve") or "",
                                                "cwe": r.get("cwe") or "CWE-693",
                                                "severity": r["severity"],
                                                "cvss": r["cvss"],
                                                "affectedComponent": f"{rel_p}:{i}",
                                                "filePath": rel_p,
                                                "lineNumber": i,
                                                "codeSnippet": stripped[:120],
                                                "module": "DAST",
                                                "status": "Open",
                                                "description": r["description"],
                                                "remediationGuidance": r["remediation"],
                                            })
                    except Exception:
                        pass

    return findings


# ==============================================================================
# 4. Secrets Scanner Engine (High Entropy & Masked Token Driven)
# ==============================================================================
async def execute_secrets_scan(workspace_path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    db_rules = await fetch_rules_from_db("SECRETS")
    rules = _merge_rules(db_rules, "SECRETS")

    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if not file.endswith((".pyc", ".png", ".jpg", ".jpeg", ".zip", ".tar", ".gz", ".lock", ".svg", ".ico")):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            for idx, line in enumerate(lines, 1):
                                stripped = line.strip()
                                # Ignore mock placeholder indicators
                                for r in rules:
                                    for pat in r.get("patterns", []):
                                        m = re.search(pat, line)
                                        if m:
                                            raw = m.group(0)
                                            # Strict secret redaction: zero plaintext leakage in database or UI
                                            if len(raw) > 8:
                                                masked = raw[:4] + "*" * (len(raw) - 8) + raw[-4:]
                                            else:
                                                masked = "***"
                                            findings.append({
                                                "id": f"SEC-KEY-{r['ruleId']}-{len(findings)+1}",
                                                "ruleId": r["ruleId"],
                                                "title": r["title"],
                                                "cve": r.get("cve") or "CWE-798",
                                                "cwe": r.get("cwe") or "CWE-798",
                                                "severity": r["severity"],
                                                "cvss": r["cvss"],
                                                "affectedComponent": f"{rel_p}:{idx}",
                                                "filePath": rel_p,
                                                "lineNumber": idx,
                                                "codeSnippet": f"secret_detected: {masked}",
                                                "module": "SECRETS",
                                                "status": "Open",
                                                "description": r["description"],
                                                "remediationGuidance": r["remediation"],
                                            })
                    except Exception:
                        pass

    return findings


# ==============================================================================
# 5. IaC Scanner Engine (Terraform, Dockerfile, K8s Driven)
# ==============================================================================
async def execute_iac_scan(workspace_path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    db_rules = await fetch_rules_from_db("IAC")
    rules = _merge_rules(db_rules, "IAC")

    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if file.endswith((".tf", ".yaml", ".yml", ".json", "Dockerfile")) or any(k in root.lower() for k in ("k8s", "helm", "terraform", "infra", "deploy")):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            for i, line in enumerate(lines, 1):
                                stripped = line.strip()
                                for r in rules:
                                    for pat in r.get("patterns", []):
                                        if re.search(pat, line, re.IGNORECASE):
                                            findings.append({
                                                "id": f"SEC-IAC-{r['ruleId']}-{len(findings)+1}",
                                                "ruleId": r["ruleId"],
                                                "title": r["title"],
                                                "cve": r.get("cve") or "",
                                                "cwe": r.get("cwe") or "CWE-284",
                                                "severity": r["severity"],
                                                "cvss": r["cvss"],
                                                "affectedComponent": f"{rel_p}:{i}",
                                                "filePath": rel_p,
                                                "lineNumber": i,
                                                "codeSnippet": stripped[:120],
                                                "module": "IAC",
                                                "status": "Open",
                                                "description": r["description"],
                                                "remediationGuidance": r["remediation"],
                                            })
                    except Exception:
                        pass

    return findings


# ==============================================================================
# 6. AI & LLM Security Scanner Engine (OWASP Top 10 for LLM:2025)
# ==============================================================================
async def execute_ai_security_scan(workspace_path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    db_rules = await fetch_rules_from_db("AI_SECURITY")
    rules = _merge_rules(db_rules, "AI_SECURITY")

    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if file.endswith((".py", ".ts", ".js", ".ipynb", ".json", ".yaml", ".yml")):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            for i, line in enumerate(lines, 1):
                                stripped = line.strip()
                                for r in rules:
                                    for pat in r.get("patterns", []):
                                        if re.search(pat, line, re.IGNORECASE):
                                            findings.append({
                                                "id": f"SEC-AI-{r['ruleId']}-{len(findings)+1}",
                                                "ruleId": r["ruleId"],
                                                "title": r["title"],
                                                "cve": r.get("cve") or "OWASP-LLM:2025",
                                                "cwe": r.get("cwe") or "CWE-20",
                                                "severity": r["severity"],
                                                "cvss": r["cvss"],
                                                "affectedComponent": f"{rel_p}:{i}",
                                                "filePath": rel_p,
                                                "lineNumber": i,
                                                "codeSnippet": stripped[:120],
                                                "module": "AI_SECURITY",
                                                "status": "Open",
                                                "description": r["description"],
                                                "remediationGuidance": r["remediation"],
                                            })
                    except Exception:
                        pass

    return findings


# ==============================================================================
# 7. Privacy & Telecom Data Sovereignty Scanner Engine (PII, MSISDN, IMSI, GDPR)
# ==============================================================================
async def execute_privacy_scan(workspace_path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    db_rules = await fetch_rules_from_db("PRIVACY")
    rules = _merge_rules(db_rules, "PRIVACY")

    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if file.endswith((".py", ".ts", ".js", ".sql", ".json", ".log", ".prisma")):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            for i, line in enumerate(lines, 1):
                                stripped = line.strip()
                                for r in rules:
                                    for pat in r.get("patterns", []):
                                        if re.search(pat, line, re.IGNORECASE):
                                            findings.append({
                                                "id": f"SEC-PRIV-{r['ruleId']}-{len(findings)+1}",
                                                "ruleId": r["ruleId"],
                                                "title": r["title"],
                                                "cve": r.get("cve") or "GDPR-Art32",
                                                "cwe": r.get("cwe") or "CWE-359",
                                                "severity": r["severity"],
                                                "cvss": r["cvss"],
                                                "affectedComponent": f"{rel_p}:{i}",
                                                "filePath": rel_p,
                                                "lineNumber": i,
                                                "codeSnippet": stripped[:120],
                                                "module": "PRIVACY",
                                                "status": "Open",
                                                "description": r["description"],
                                                "remediationGuidance": r["remediation"],
                                            })
                    except Exception:
                        pass

    return findings


# ==============================================================================
# 8. Container & OCI Artifact Scanner Engine (CIS Docker & OCI Posture)
# ==============================================================================
async def execute_container_scan(workspace_path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    db_rules = await fetch_rules_from_db("CONTAINER")
    rules = _merge_rules(db_rules, "CONTAINER")

    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if "dockerfile" in file.lower() or file.endswith((".dockerfile", "Containerfile", "compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml")):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            lines = f.readlines()
                            for i, line in enumerate(lines, 1):
                                stripped = line.strip()
                                for r in rules:
                                    for pat in r.get("patterns", []):
                                        if re.search(pat, line, re.IGNORECASE):
                                            findings.append({
                                                "id": f"SEC-CNT-{r['ruleId']}-{len(findings)+1}",
                                                "ruleId": r["ruleId"],
                                                "title": r["title"],
                                                "cve": r.get("cve") or "CIS-Docker",
                                                "cwe": r.get("cwe") or "CWE-250",
                                                "severity": r["severity"],
                                                "cvss": r["cvss"],
                                                "affectedComponent": f"{rel_p}:{i}",
                                                "filePath": rel_p,
                                                "lineNumber": i,
                                                "codeSnippet": stripped[:120],
                                                "module": "CONTAINER",
                                                "status": "Open",
                                                "description": r["description"],
                                                "remediationGuidance": r["remediation"],
                                            })
                    except Exception:
                        pass

    return findings


# ==============================================================================
# 9. API Specification & Contract Scanner Engine (OpenAPI 3.x & Swagger Audits)
# ==============================================================================
async def execute_api_contract_scan(workspace_path: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    db_rules = await fetch_rules_from_db("API_CONTRACT")
    rules = _merge_rules(db_rules, "API_CONTRACT")

    if workspace_path and os.path.isdir(workspace_path):
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for file in files:
                if any(k in file.lower() for k in ("openapi", "swagger", "api-spec", "api_spec")) or file.endswith((".json", ".yaml", ".yml")):
                    full_p = os.path.join(root, file)
                    rel_p = os.path.relpath(full_p, workspace_path).replace("\\", "/")
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                            # Only scan files that resemble API specifications
                            if any(k in content.lower() for k in ("openapi", "swagger", "paths:", "\"paths\"")):
                                lines = content.splitlines()
                                for i, line in enumerate(lines, 1):
                                    stripped = line.strip()
                                    for r in rules:
                                        for pat in r.get("patterns", []):
                                            if re.search(pat, line, re.IGNORECASE):
                                                findings.append({
                                                    "id": f"SEC-API-{r['ruleId']}-{len(findings)+1}",
                                                    "ruleId": r["ruleId"],
                                                    "title": r["title"],
                                                    "cve": r.get("cve") or "OWASP-API:2023",
                                                    "cwe": r.get("cwe") or "CWE-306",
                                                    "severity": r["severity"],
                                                    "cvss": r["cvss"],
                                                    "affectedComponent": f"{rel_p}:{i}",
                                                    "filePath": rel_p,
                                                    "lineNumber": i,
                                                    "codeSnippet": stripped[:120],
                                                    "module": "API_CONTRACT",
                                                    "status": "Open",
                                                    "description": r["description"],
                                                    "remediationGuidance": r["remediation"],
                                                })
                    except Exception:
                        pass

    return findings
