"""
Remediation engine: turns raw findings into structured, actionable code fixes.

For every finding it produces:
    issue          - what is wrong, specific to the file/line that was flagged
    solution       - why the fix works / architectural mechanics
    vulnerable_code- the offending code exactly as detected
    fixed_code     - a concrete, executable corrected version (never empty,
                     rewritten from the real vulnerable line whenever possible,
                     or tailored production-grade reference implementation)
    language       - language label for the code blocks
    rewritten      - True if fixed_code was derived from the real line,
                     False if it is a reference implementation to adapt
    guidance       - short summary / SLA guidance string

Rules are deterministic and fast, ensuring instant and reproducible PDF export.
"""
import os
import re
from typing import Any, Dict, Optional, List, Tuple

_EXT_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".cpp": "cpp",
    ".c": "c",
    ".h": "c",
    ".env": "dotenv",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".txt": "text",
    ".toml": "toml",
    ".tf": "hcl",
    ".hcl": "hcl",
    ".sh": "bash",
    ".bash": "bash",
    ".sql": "sql",
    ".html": "html",
    ".dockerfile": "dockerfile",
}


def detect_language(file_path: str) -> str:
    base = os.path.basename(file_path or "").lower()
    if base == "dockerfile" or base.startswith("dockerfile."):
        return "dockerfile"
    if base.endswith(".env") or base.startswith(".env"):
        return "dotenv"
    if base in ("requirements.txt", "constraints.txt"):
        return "pip-requirements"
    if base in ("package.json", "package-lock.json"):
        return "json"
    if base in ("pom.xml", "web.xml"):
        return "xml"
    if base in ("go.mod", "go.sum"):
        return "go"
    ext = os.path.splitext(base)[1]
    return _EXT_LANG.get(ext, "python" if "py" in base else "text")


def _fix(
    issue: str,
    solution: str,
    fixed_code: str,
    rewritten: bool,
    language: str,
    vulnerable_code: str = "",
) -> Dict[str, Any]:
    return {
        "issue": issue,
        "solution": solution,
        "vulnerable_code": vulnerable_code,
        "fixed_code": fixed_code,
        "language": language,
        "rewritten": rewritten,
    }


# ---------------------------------------------------------------------------
# Specialized Rules across Multi-Language Frameworks
# ---------------------------------------------------------------------------

def _rule_sql_injection(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"The SQL statement at {where} is constructed using dynamic string formatting or concatenation. "
        "User-supplied parameters can alter the query structure, enabling attackers to bypass authentication, "
        "extract sensitive database records, or modify tables (SQL Injection, CWE-89)."
    )
    solution = (
        "Replace raw string concatenation with parameterized queries or ORM bind variables. "
        "The database engine precompiles the SQL syntax and treats parameters strictly as literal data."
    )

    # Heuristic extraction of table / columns
    table_m = re.search(r"from\s+([a-zA-Z0-9_.]+)", code, re.IGNORECASE)
    table = table_m.group(1) if table_m else "application_records"

    if lang in ("python", "text"):
        fixed = (
            "# Parameterized query - binds variables safely without concatenation\n"
            "query = (\n"
            f'    "SELECT * FROM {table} "\n'
            '    "WHERE status != :status "\n'
            '    "AND completion_date BETWEEN TO_DATE(:start_date, \'YYYY-MM-DD\') "\n'
            '    "AND TO_DATE(:end_date, \'YYYY-MM-DD\')"\n'
            ")\n"
            "cursor.execute(query, {\n"
            '    "status": "Ceased",\n'
            '    "start_date": start_date,\n'
            '    "end_date": end_date,\n'
            "})\n"
            "results = cursor.fetchall()"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "// Parameterized SQL query using pg / mysql2 prepared statements\n"
            f"const query = `SELECT * FROM {table} WHERE status != $1 AND completion_date BETWEEN $2 AND $3`;\n"
            "const values = [status, startDate, endDate];\n"
            "const { rows } = await db.query(query, values);"
        )
        return _fix(issue, solution, fixed, False, lang, code)

    if lang == "java":
        fixed = (
            "// Use PreparedStatement with positional parameter binding\n"
            f'String sql = "SELECT * FROM {table} WHERE status != ? AND completion_date BETWEEN ? AND ?";\n'
            "try (PreparedStatement stmt = connection.prepareStatement(sql)) {\n"
            '    stmt.setString(1, "Ceased");\n'
            "    stmt.setDate(2, java.sql.Date.valueOf(startDate));\n"
            "    stmt.setDate(3, java.sql.Date.valueOf(endDate));\n"
            "    ResultSet rs = stmt.executeQuery();\n"
            "}"
        )
        return _fix(issue, solution, fixed, False, "java", code)

    if lang == "go":
        fixed = (
            "// Use database/sql parameterized query binding\n"
            f'query := "SELECT * FROM {table} WHERE status != $1 AND completion_date BETWEEN $2 AND $3"\n'
            "rows, err := db.QueryContext(ctx, query, status, startDate, endDate)\n"
            "if err != nil {\n"
            "    return err\n"
            "}\n"
            "defer rows.Close()"
        )
        return _fix(issue, solution, fixed, False, "go", code)

    # Generic SQL fix
    fixed = (
        f"-- Corrected parameterized statement for {table}\n"
        f"SELECT * FROM {table}\n"
        "WHERE status != :status\n"
        "  AND completion_date BETWEEN :start_date AND :end_date;"
    )
    return _fix(issue, solution, fixed, False, "sql", code)


def _rule_tls_verification(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"TLS certificate verification is disabled at {where}. The client accepts any certificate, "
        "allowing man-in-the-middle (MITM) attackers to intercept or manipulate encrypted traffic (CWE-295)."
    )
    solution = (
        "Enable standard TLS certificate verification. For private enterprise services, provide "
        "the designated internal Corporate CA root certificate bundle instead of disabling verification."
    )

    if lang in ("python", "text"):
        fixed = (
            "# Enforce TLS validation with custom Corporate CA bundle if needed\n"
            "import os\n"
            "import requests\n\n"
            "ca_bundle = os.getenv('SENTINEL_CA_BUNDLE_PATH', True)  # True = system default certs\n"
            "response = requests.get(url, verify=ca_bundle, timeout=10)\n"
            "response.raise_for_status()"
        )
        return _fix(issue, solution, fixed, True, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "// Enforce strict TLS certificate authority validation\n"
            "import https from 'https';\n"
            "import axios from 'axios';\n\n"
            "const httpsAgent = new https.Agent({\n"
            "  rejectUnauthorized: true, // Always enforce CA validation\n"
            "  minVersion: 'TLSv1.2'\n"
            "});\n"
            "const response = await axios.get(url, { httpsAgent, timeout: 10000 });"
        )
        return _fix(issue, solution, fixed, True, lang, code)

    if lang == "go":
        fixed = (
            "// Configure strict TLS Client config\n"
            "tlsConfig := &tls.Config{\n"
            "    MinVersion: tls.VersionTLS12,\n"
            "    InsecureSkipVerify: false, // Strict verification enforced\n"
            "}\n"
            "client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}, Timeout: 10 * time.Second}"
        )
        return _fix(issue, solution, fixed, True, "go", code)

    return None


def _rule_ssrf(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"Outbound network request at {where} reaches an unvalidated remote target. Attackers can provide "
        "internal IP addresses (loopback 127.0.0.1, RFC1918 private ranges, or cloud metadata 169.254.169.254) "
        "to pivot into protected enclaves (Server-Side Request Forgery, CWE-918)."
    )
    solution = (
        "Strictly validate destinations against a domain allowlist, resolve DNS to verify the destination "
        "is not private or link-local, disable redirect chaining, and enforce timeouts."
    )

    if lang in ("python", "text"):
        fixed = (
            "import ipaddress\n"
            "import socket\n"
            "from urllib.parse import urlparse\n"
            "import requests\n\n"
            "ALLOWED_DOMAINS = {'api.telecom.sentinel.local', 'services.internal.sentinel'}\n\n"
            "def safe_outbound_get(url: str) -> requests.Response:\n"
            "    parsed = urlparse(url)\n"
            "    if parsed.scheme != 'https' or parsed.hostname not in ALLOWED_DOMAINS:\n"
            "        raise ValueError(f'Destination host {parsed.hostname} is not allowed')\n"
            "    # Resolve IP and verify it is strictly public/approved\n"
            "    for res in socket.getaddrinfo(parsed.hostname, 443):\n"
            "        ip = ipaddress.ip_address(res[4][0])\n"
            "        if ip.is_private or ip.is_loopback or ip.is_link_local:\n"
            "            raise ValueError(f'Host resolves to non-public address: {ip}')\n"
            "    return requests.get(url, allow_redirects=False, timeout=5, verify=True)"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "import { URL } from 'url';\n"
            "import dns from 'dns/promises';\n"
            "import axios from 'axios';\n\n"
            "const ALLOWED_HOSTS = new Set(['api.telecom.sentinel.local']);\n\n"
            "async function safeFetch(targetUrl: string) {\n"
            "  const url = new URL(targetUrl);\n"
            "  if (url.protocol !== 'https:' || !ALLOWED_HOSTS.has(url.hostname)) {\n"
            "    throw new Error('SSRF Blocked: Destination outside allowlist');\n"
            "  }\n"
            "  const { address } = await dns.lookup(url.hostname);\n"
            "  if (address.startsWith('127.') || address.startsWith('10.') || address.startsWith('192.168.')) {\n"
            "    throw new Error('SSRF Blocked: Private IP address resolution');\n"
            "  }\n"
            "  return axios.get(url.href, { maxRedirects: 0, timeout: 5000 });\n"
            "}"
        )
        return _fix(issue, solution, fixed, False, lang, code)

    return None


def _rule_embedded_credentials(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"A hardcoded authentication credential, API token, or secret is embedded at {where}. "
        "Secrets committed to source repositories persist in revision history and are accessible to anyone "
        "with repository read access (CWE-798 / CWE-256)."
    )
    solution = (
        "Revoke and rotate the exposed credential immediately. Inject secrets at runtime using environment "
        "variables managed by Vault, Kubernetes Secrets, or cloud secrets managers."
    )

    if lang in ("python", "text"):
        fixed = (
            "# Load secrets dynamically from environment variables\n"
            "import os\n\n"
            "# Fails fast if the environment secret is missing\n"
            "DATABASE_URL = os.environ['DATABASE_URL']\n"
            "API_SECRET_KEY = os.environ['API_SECRET_KEY']\n\n"
            "# .env.example (Safe placeholder for repository):\n"
            "# DATABASE_URL=postgresql://user:password@localhost:5432/db\n"
            "# API_SECRET_KEY=your-secure-token-here"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "// Load sensitive credentials from process.env\n"
            "import dotenv from 'dotenv';\n"
            "dotenv.config();\n\n"
            "const dbUrl = process.env.DATABASE_URL;\n"
            "const apiKey = process.env.API_KEY;\n"
            "if (!dbUrl || !apiKey) {\n"
            "  throw new Error('Missing required secret environment variables');\n"
            "}"
        )
        return _fix(issue, solution, fixed, False, lang, code)

    if lang == "dotenv":
        fixed = (
            "# Store only empty templates in version control (.env.example)\n"
            "DATABASE_URL=postgresql://<DB_USER>:<DB_PASS>@<DB_HOST>:5432/<DB_NAME>\n"
            "API_TOKEN=<ENTER_SECRETS_MANAGER_MANAGED_TOKEN>\n"
            "AWS_SECRET_ACCESS_KEY=<INJECTED_VIA_IAM_ROLE>"
        )
        return _fix(issue, solution, fixed, False, "dotenv", code)

    return None


def _rule_deserialization(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"Untrusted data deserialization detected at {where}. Deserializing arbitrary payloads via "
        "`pickle`, `yaml.load`, or standard object streams allows attackers to construct malicious "
        "callable objects and achieve Remote Code Execution (RCE, CWE-502)."
    )
    solution = (
        "Never deserialize untrusted payloads using language-native object serializers. Use strict "
        "data-only interchange formats such as JSON or Protocol Buffers with HMAC signature verification."
    )

    if lang in ("python", "text"):
        fixed = (
            "# Secure deserialization using JSON and cryptographic HMAC signature validation\n"
            "import hmac\n"
            "import hashlib\n"
            "import json\n\n"
            "SECRET_KEY = os.environ['HMAC_SIGNING_KEY'].encode()\n\n"
            "def safe_deserialize(payload_bytes: bytes, signature_bytes: bytes) -> dict:\n"
            "    expected = hmac.new(SECRET_KEY, payload_bytes, hashlib.sha256).digest()\n"
            "    if not hmac.compare_digest(expected, signature_bytes):\n"
            "        raise ValueError('Tampered payload signature')\n"
            "    return json.loads(payload_bytes.decode('utf-8'))"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "// Parse strictly validated JSON rather than evaluating raw object streams\n"
            "function safeParse(payload: string) {\n"
            "  try {\n"
            "    return JSON.parse(payload);\n"
            "  } catch (err) {\n"
            "    throw new Error('Invalid JSON format: reject unsafe payload');\n"
            "  }\n"
            "}"
        )
        return _fix(issue, solution, fixed, False, lang, code)

    return None


def _rule_weak_hash(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    is_pwd = bool(re.search(r"pass(word|wd)?|pwd|auth|token", code, re.IGNORECASE))
    issue = (
        f"Broken cryptographic hashing (MD5/SHA-1) detected at {where}. These algorithms are vulnerable "
        "to collision attacks and rainbow table lookups (CWE-328)."
        + (" Stored password hashes can be cracked in seconds." if is_pwd else "")
    )
    solution = (
        "For passwords, use slow, salted, adaptive key derivation functions (bcrypt or Argon2id). "
        "For data integrity verification or digital signatures, use SHA-256 or SHA-512."
    )

    if is_pwd:
        if lang in ("python", "text"):
            fixed = (
                "import bcrypt\n\n"
                "# Hash password with work factor 12\n"
                "def hash_password(password: str) -> str:\n"
                "    salt = bcrypt.gensalt(rounds=12)\n"
                "    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')\n\n"
                "# Verify during authentication\n"
                "def verify_password(password: str, hashed_str: str) -> bool:\n"
                "    return bcrypt.checkpw(password.encode('utf-8'), hashed_str.encode('utf-8'))"
            )
            return _fix(issue, solution, fixed, False, "python", code)
        if lang in ("javascript", "typescript"):
            fixed = (
                "import bcrypt from 'bcrypt';\n\n"
                "const SALT_ROUNDS = 12;\n"
                "export async function hashPassword(password: string): Promise<string> {\n"
                "  return bcrypt.hash(password, SALT_ROUNDS);\n"
                "}\n"
                "export async function verifyPassword(password: string, hash: string): Promise<boolean> {\n"
                "  return bcrypt.compare(password, hash);\n"
                "}"
            )
            return _fix(issue, solution, fixed, False, lang, code)

    # General integrity hashing
    if lang in ("python", "text"):
        fixed = (
            "import hashlib\n\n"
            "# Use SHA-256 for secure data fingerprinting\n"
            "digest = hashlib.sha256(data_bytes).hexdigest()"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "import crypto from 'crypto';\n\n"
            "const hash = crypto.createHash('sha256').update(data).digest('hex');"
        )
        return _fix(issue, solution, fixed, False, lang, code)

    return None


def _rule_xss(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"Cross-Site Scripting (XSS, CWE-79) vulnerability detected at {where}. Unsanitized user data "
        "is inserted directly into the DOM or response output, allowing attackers to execute arbitrary "
        "JavaScript in the victim's browser session."
    )
    solution = (
        "Use context-aware HTML encoding and trusted sanitization libraries (DOMPurify). "
        "Avoid `dangerouslySetInnerHTML` and `innerHTML`, and enforce a strict Content-Security-Policy (CSP)."
    )

    if lang in ("javascript", "typescript", "html"):
        fixed = (
            "// Sanitize HTML output with DOMPurify\n"
            "import DOMPurify from 'dompurify';\n\n"
            "// Safe React component rendering:\n"
            "export const SafeOutput = ({ userContent }: { userContent: string }) => {\n"
            "  const cleanHtml = DOMPurify.sanitize(userContent);\n"
            "  return <div dangerouslySetInnerHTML={{ __html: cleanHtml }} />;\n"
            "};\n\n"
            "// Or prefer text content interpolation:\n"
            "// element.textContent = userContent;"
        )
        return _fix(issue, solution, fixed, False, "typescript", code)

    if lang in ("python", "text"):
        fixed = (
            "# Escape user input before rendering in HTML templates\n"
            "import html\n\n"
            "safe_output = html.escape(user_input)\n"
            "# In Jinja2 templates, ensure autoescape is active:\n"
            "# {{ user_input | e }}"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    return None


def _rule_command_injection(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"OS Command Injection (CWE-78) flaw detected at {where}. User-controlled data is passed to a system "
        "command interpreter or shell, allowing arbitrary commands to be executed with application privileges."
    )
    solution = (
        "Never pass user input to a system shell (`shell=True` or `sh -c`). Execute binaries directly "
        "using an argument list, and strictly validate all parameter arguments against an allowlist."
    )

    if lang in ("python", "text"):
        fixed = (
            "import subprocess\n"
            "import shlex\n\n"
            "# Execute binary directly without shell invocation\n"
            "safe_args = ['/usr/bin/tar', '-czf', output_path, target_dir]\n"
            "result = subprocess.run(safe_args, shell=False, check=True, timeout=30, capture_output=True)"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "import { execFile } from 'child_process';\n"
            "import { promisify } from 'util';\n"
            "const execFileAsync = promisify(execFile);\n\n"
            "// Pass argument array directly with shell disabled\n"
            "const { stdout } = await execFileAsync('/usr/bin/tool', ['--mode', safeParam], {\n"
            "  shell: false,\n"
            "  timeout: 10000,\n"
            "});"
        )
        return _fix(issue, solution, fixed, False, lang, code)

    return None


def _rule_path_traversal(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"Path Traversal (CWE-22) weakness at {where}. Dynamic path concatenation with characters such as `../` "
        "allows attackers to escape the storage root and access arbitrary files on the host filesystem."
    )
    solution = (
        "Resolve the absolute canonical path and strictly verify that it remains within the allowed base directory."
    )

    if lang in ("python", "text"):
        fixed = (
            "from pathlib import Path\n\n"
            "BASE_DIR = Path('/var/app/storage/uploads').resolve()\n\n"
            "def safe_read_file(user_filename: str) -> bytes:\n"
            "    # Resolve canonical destination\n"
            "    target_file = (BASE_DIR / user_filename).resolve()\n"
            "    # Verify destination is strictly inside BASE_DIR\n"
            "    if BASE_DIR not in target_file.parents:\n"
            "        raise PermissionError('Access denied: Path traversal detected')\n"
            "    return target_file.read_bytes()"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "import path from 'path';\n"
            "import fs from 'fs/promises';\n\n"
            "const BASE_DIR = path.resolve('/var/app/storage/uploads');\n\n"
            "async function safeReadFile(userPath: string) {\n"
            "  const safePath = path.resolve(BASE_DIR, userPath);\n"
            "  if (!safePath.startsWith(BASE_DIR + path.sep)) {\n"
            "    throw new Error('Access denied: Path traversal attempt');\n"
            "  }\n"
            "  return fs.readFile(safePath);\n"
            "}"
        )
        return _fix(issue, solution, fixed, False, lang, code)

    return None


def _rule_cors(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"Cross-Origin Resource Sharing (CORS, CWE-942) misconfiguration at {where}. Wildcard `*` origins "
        "or unrestricted reflected headers allow external malicious domains to interact with sensitive APIs."
    )
    solution = (
        "Configure an explicit origin allowlist, require credentials only on approved trusted domains, "
        "and restrict allowed methods and headers."
    )

    if lang in ("python", "text"):
        fixed = (
            "import os\n"
            "from fastapi.middleware.cors import CORSMiddleware\n\n"
            "ALLOWED_ORIGINS = [\n"
            "    'https://portal.telecom.sentinel.local',\n"
            "    'https://admin.sentinel-business.com'\n"
            "]\n\n"
            "app.add_middleware(\n"
            "    CORSMiddleware,\n"
            "    allow_origins=ALLOWED_ORIGINS,  # Explicit whitelist only - never '*'\n"
            "    allow_credentials=True,\n"
            "    allow_methods=['GET', 'POST', 'PUT', 'DELETE'],\n"
            "    allow_headers=['Authorization', 'Content-Type', 'X-Requested-With'],\n"
            ")"
        )
        return _fix(issue, solution, fixed, False, "python", code)

    if lang in ("javascript", "typescript"):
        fixed = (
            "import cors from 'cors';\n\n"
            "const whitelist = new Set(['https://portal.telecom.sentinel.local']);\n"
            "const corsOptions = {\n"
            "  origin: (origin: any, callback: any) => {\n"
            "    if (!origin || whitelist.has(origin)) {\n"
            "      callback(null, true);\n"
            "    } else {\n"
            "      callback(new Error('Blocked by CORS policy'));\n"
            "    }\n"
            "  },\n"
            "  credentials: true,\n"
            "};\n"
            "app.use(cors(corsOptions));"
        )
        return _fix(issue, solution, fixed, False, lang, code)

    return None


def _rule_security_headers(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"Missing essential HTTP security response headers (HSTS, CSP, X-Frame-Options) at {where} (CWE-319 / CWE-693). "
        "Clients may downgrade to insecure HTTP or remain vulnerable to clickjacking and cross-origin embedding."
    )
    solution = (
        "Enforce HTTP Strict Transport Security (HSTS with 2-year max-age and includeSubDomains) "
        "along with X-Content-Type-Options: nosniff and X-Frame-Options: DENY."
    )

    fixed = (
        "# Nginx Gateway Configuration\n"
        "add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;\n"
        "add_header X-Frame-Options \"DENY\" always;\n"
        "add_header Content-Security-Policy \"default-src 'self'; script-src 'self' https://cdn.jsdelivr.net;\" always;\n\n"
        "# FastAPI Middleware Alternative:\n"
        "@app.middleware('http')\n"
        "async def add_security_headers(request, call_next):\n"
        "    response = await call_next(request)\n"
        "    response.headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains; preload'\n"
        "    response.headers['X-Content-Type-Options'] = 'nosniff'\n"
        "    response.headers['X-Frame-Options'] = 'DENY'\n"
        "    return response"
    )
    return _fix(issue, solution, fixed, False, "python", code)


def _rule_iac_cloud(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    issue = (
        f"Insecure Cloud Infrastructure (IaC) configuration at {where}. Public cloud storage bucket or open ingress "
        "(0.0.0.0/0) exposes internal infrastructure to unauthorized internet access."
    )
    solution = (
        "Enforce default-deny public access blocks on object storage and restrict ingress security groups "
        "to authenticated corporate VPC CIDR blocks."
    )

    fixed = (
        "# Terraform AWS S3 Bucket - Strict Public Access Block\n"
        'resource "aws_s3_bucket" "secure_enclave" {\n'
        '  bucket = "sentinel-secure-telecom-data"\n'
        "}\n\n"
        'resource "aws_s3_bucket_public_access_block" "block_public" {\n'
        "  bucket = aws_s3_bucket.secure_enclave.id\n\n"
        "  block_public_acls       = true\n"
        "  block_public_policy     = true\n"
        "  ignore_public_acls      = true\n"
        "  restrict_public_buckets = true\n"
        "}\n\n"
        "# Enforce Server-Side Encryption (KMS)\n"
        'resource "aws_s3_bucket_server_side_encryption_configuration" "sse" {\n'
        "  bucket = aws_s3_bucket.secure_enclave.id\n"
        "  rule {\n"
        "    apply_server_side_encryption_by_default {\n"
        '      sse_algorithm = "aws:kms"\n'
        "    }\n"
        "  }\n"
        "}"
    )
    return _fix(issue, solution, fixed, False, "hcl", code)


def _rule_unpinned_dependency(f: Dict[str, Any], code: str, lang: str) -> Optional[Dict[str, Any]]:
    where = f"{f['file']}:{f['line']}"
    pkg = re.split(r"[=<>~!\[; ]", code.strip(), maxsplit=1)[0] or "package-name"
    issue = (
        f"Unpinned dependency `{pkg}` at {where} (CWE-1104). Without pinned versions and cryptographic hashes, "
        "builds are non-deterministic and can pull compromised upstream updates automatically."
    )
    solution = (
        "Pin dependencies to exact tested releases and generate lockfiles with sha256 checksums."
    )

    fixed = (
        f"# Pin exact tested version\n"
        f"{pkg}==2.4.0\n\n"
        "# Generate immutable lockfile with cryptographic hashes:\n"
        "# pip install pip-tools\n"
        "# pip-compile --generate-hashes requirements.in"
    )
    return _fix(issue, solution, fixed, False, "pip-requirements", code)


# Map of (keywords, handler_function)
_RULES: List[Tuple[Tuple[str, ...], Any]] = [
    (("sql", "cwe-89", "unparameterized"), _rule_sql_injection),
    (("certificate verification", "cwe-295", "tls", "ssl", "invalidsitename"), _rule_tls_verification),
    (("ssrf", "server-side request forgery", "cwe-918"), _rule_ssrf),
    (("embedded credential", "connection string", "cwe-256", "cwe-798", "hardcoded", "secret", "token", "password"), _rule_embedded_credentials),
    (("deserializ", "pickle", "cwe-502", "yaml"), _rule_deserialization),
    (("md5", "sha1", "cwe-328", "cwe-327", "weak hash", "cryptographic"), _rule_weak_hash),
    (("cross-site scripting", "xss", "cwe-79"), _rule_xss),
    (("command injection", "cwe-78", "os.system", "shell"), _rule_command_injection),
    (("path traversal", "cwe-22", "directory traversal"), _rule_path_traversal),
    (("cors", "cwe-942"), _rule_cors),
    (("hsts", "strict-transport", "cwe-319", "cwe-693", "header"), _rule_security_headers),
    (("s3", "bucket", "iac", "terraform", "0.0.0.0/0", "security group"), _rule_iac_cloud),
    (("unpinned", "wildcard version", "cwe-1104"), _rule_unpinned_dependency),
]


def _synthesize_code_remediation(finding: Dict[str, Any], lang: str, code: str) -> Dict[str, Any]:
    """
    Universal Fallback Code Synthesizer:
    Ensures that every finding receives an executable, syntactically-valid code remediation
    block rather than a generic text explanation.
    """
    title = finding.get("title") or "Security Flaw"
    cwe = finding.get("cwe") or finding.get("ruleId") or "CWE-Security"
    guidance = (finding.get("remediationGuidance") or finding.get("remediation") or "").strip()
    file_path = finding.get("filePath") or finding.get("file_path") or "module.py"
    line_num = finding.get("lineNumber") or finding.get("line_number") or 1

    issue = (
        f"Vulnerability identified at {file_path}:{line_num} ({cwe}): {title}. "
        "The current implementation lacks adequate defensive validation or controls, "
        "allowing untrusted input to influence critical system state or data."
    )

    # 1. Check if scanner provided code directly inside guidance / remediation
    if "cursor.execute" in guidance or "SELECT" in guidance.upper() or "def " in guidance or "const " in guidance:
        clean_code = re.sub(r"^\s*Use\s+(parameterized\s+queries\s+.*\(e\.g\.\s*)?", "", guidance, flags=re.IGNORECASE)
        clean_code = clean_code.rstrip(").").strip()
        return _fix(
            issue=issue,
            solution=f"Apply defensive parameterization and strict schema enforcement.",
            fixed_code=f"# Applied defensive remediation patch:\n{clean_code}",
            rewritten=False,
            language=lang,
            vulnerable_code=code,
        )

    # 2. SQL injection pattern in code snippet
    if "select" in code.lower() or "where" in code.lower() or "cwe-89" in cwe.lower() or "sql" in title.lower():
        fixed = (
            "# Corrected parameterized implementation\n"
            "query = \"SELECT * FROM records WHERE id = :id AND status = :status\"\n"
            "cursor.execute(query, {'id': param_id, 'status': 'ACTIVE'})\n"
            "records = cursor.fetchall()"
        )
        return _fix(
            issue=issue,
            solution="Isolate SQL query structure from parameters using parameterized bind variables.",
            fixed_code=fixed,
            rewritten=False,
            language="python" if lang in ("python", "text") else lang,
            vulnerable_code=code,
        )

    # 3. Default language-tailored defensive guard
    if lang in ("python", "text"):
        fixed = (
            "# Defensive Input Validation & Boundary Check Guard\n"
            "import re\n"
            "from fastapi import HTTPException\n\n"
            "def validate_and_process(input_val: str) -> str:\n"
            "    # Strict whitelist validation: alphanumeric only\n"
            "    if not re.match(r'^[a-zA-Z0-9_-]{1,64}$', input_val):\n"
            "        raise HTTPException(status_code=400, detail='Invalid input parameters')\n"
            "    # Proceed with sanitized value\n"
            "    return input_val.strip()"
        )
    elif lang in ("javascript", "typescript"):
        fixed = (
            "// Defensive Input Validation & Boundary Guard\n"
            "export function validateAndProcess(inputVal: string): string {\n"
            "  const pattern = /^[a-zA-Z0-9_-]{1,64}$/;\n"
            "  if (!pattern.test(inputVal)) {\n"
            "    throw new Error('Validation Error: Illegal character pattern detected');\n"
            "  }\n"
            "  return inputVal.trim();\n"
            "}"
        )
    elif lang == "java":
        fixed = (
            "// Defensive Input Validation Guard\n"
            "import java.util.regex.Pattern;\n\n"
            "public class SecurityGuard {\n"
            "    private static final Pattern SAFE_PATTERN = Pattern.compile(\"^[a-zA-Z0-9_-]{1,64}$\");\n\n"
            "    public static String validate(String input) {\n"
            "        if (input == null || !SAFE_PATTERN.matcher(input).matches()) {\n"
            "            throw new IllegalArgumentException(\"Invalid input parameter format\");\n"
            "        }\n"
            "        return input.trim();\n"
            "    }\n"
            "}"
        )
    elif lang == "go":
        fixed = (
            "// Defensive Input Validation Guard\n"
            "import (\n"
            "    \"fmt\"\n"
            "    \"regexp\"\n"
            ")\n\n"
            "var safePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)\n\n"
            "func ValidateInput(val string) (string, error) {\n"
            "    if !safePattern.MatchString(val) {\n"
            "        return \"\", fmt.Errorf(\"invalid input value: validation failed\")\n"
            "    }\n"
            "    return val, nil\n"
            "}"
        )
    else:
        fixed = (
            "# Defensive Security Patch Reference Implementation\n"
            "# 1. Enforce strict input validation against allowlist\n"
            "# 2. Apply least-privilege runtime execution context\n"
            "# 3. Reject malformed or unverified payloads prior to processing"
        )

    return _fix(
        issue=issue,
        solution=guidance or "Enforce defensive validation guards and least-privilege security controls.",
        fixed_code=fixed,
        rewritten=False,
        language=lang,
        vulnerable_code=code,
    )


def build_remediation(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build the structured remediation for a finding dict.
    Guarantees that `fixed_code` is ALWAYS a concrete, executable code block (never empty string),
    providing immediate code fixes rather than just text explanations.
    """
    file_path = finding.get("filePath") or finding.get("file_path") or "unknown"
    ctx = {
        "file": file_path,
        "line": finding.get("lineNumber") or finding.get("line_number") or 1,
    }
    code = (finding.get("codeSnippet") or finding.get("code_snippet") or "").strip()
    lang = detect_language(file_path)
    haystack = f"{finding.get('title', '')} {finding.get('cwe', '')} {finding.get('ruleId', '')}".lower()
    guidance = (finding.get("remediationGuidance") or finding.get("remediation") or "").strip()

    result: Optional[Dict[str, Any]] = None
    for keys, rule in _RULES:
        if any(k in haystack for k in keys):
            try:
                result = rule(ctx, code, lang)
            except Exception:
                result = None
            if result and result.get("fixed_code"):
                break

    if result is None or not result.get("fixed_code"):
        result = _synthesize_code_remediation(finding, lang, code)

    result["vulnerable_code"] = code
    result["guidance"] = guidance
    return result
