-- PostgreSQL Seed Script for Security Rules
-- Target table: security_rules

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'dast-cors-wildcard', 'DAST', 'Cross-Origin Resource Sharing (CORS) Misconfiguration', 'Access-Control-Allow-Origin header mirrors origin dynamically while allowing credentials, exposing user sessions to malicious origins.', 'HIGH', 7.4, 'CWE-942', 'CWE-942', '["Access-Control-Allow-Origin", "cors"]'::json, 'Enforce explicit domain whitelist for Access-Control-Allow-Origin; do not permit wildcard reflections.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'dast-graphql-introspection', 'DAST', 'GraphQL Schema Introspection Permitted in Production', 'Public ingress router allowed introspection query execution on GraphQL endpoint, exposing private AST schema and mutations.', 'HIGH', 7.8, 'CAPEC-169', 'CWE-200', '["/graphql", "__schema", "__type"]'::json, 'Disable introspection in Apollo / GraphQL server config when environment is set to production.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'dast-hsts-missing', 'DAST', 'Missing HTTP Strict-Transport-Security (HSTS) Header', 'Ingress reverse proxy does not emit Strict-Transport-Security with max-age >= 31536000 and includeSubDomains.', 'MED', 5.3, 'CWE-319', 'CWE-319', '["Strict-Transport-Security", "hsts"]'::json, 'Configure `add_header Strict-Transport-Security ''max-age=63072000; includeSubDomains; preload'' always;` in reverse proxy.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'iac-k8s-root-container', 'IAC', 'Container Permitted to Run as Root User', 'Container pod spec does not specify `runAsNonRoot: true` in securityContext, violating CIS Kubernetes Benchmark 5.2.6.', 'HIGH', 7.6, 'CIS-K8S-5.2.6', 'CWE-250', '["privileged:\\s*true", "runAsUser:\\s*0"]'::json, 'Add `securityContext: { runAsNonRoot: true, runAsUser: 10001, allowPrivilegeEscalation: false }` to pod spec.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'iac-terraform-open-ingress-sg', 'IAC', 'Security Group Ingress Allows 0.0.0.0/0 on SSH Port', 'AWS security group ingress rule permits unrestricted world access (0.0.0.0/0) on management port 22.', 'HIGH', 8.0, 'CIS-AWS-5.2', 'CWE-284', '["0\\.0\\.0\\.0/0.*22", "cidr_blocks.*0\\.0\\.0\\.0/0"]'::json, 'Restrict SSH ingress rule to authorized enterprise VPN CIDR blocks or migrate to AWS Systems Manager Session Manager.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'sast-insecure-deserialization', 'SAST', 'Insecure Deserialization in Object Handler', 'Deserialization of untrusted data without schema or type validation allows arbitrary remote code execution (RCE).', 'CRITICAL', 9.1, 'CVE-2026-1184', 'CWE-502', '["pickle\\.loads\\(", "yaml\\.load\\([^,)]+\\)", "eval\\(", "ObjectInputStream\\("]'::json, 'Replace with safe deserialization methods (e.g. yaml.safe_load, json.loads) and cryptographically sign serialized state.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'sast-path-traversal', 'SAST', 'Local File Inclusion via Unsanitized Path Parameter', 'Unsanitized path concatenation allows directory traversal attacks (../) to read arbitrary system files.', 'HIGH', 7.5, 'CWE-22', 'CWE-22', '["open\\(\\s*request\\.", "os\\.path\\.join\\(.*request\\.", "fs\\.readFile\\(.*req\\."]'::json, 'Validate paths using os.path.realpath and verify they reside strictly within an authorized base directory whitelist.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'sast-sql-injection', 'SAST', 'Unparameterized Dynamic SQL Query Construction', 'User-supplied input concatenated directly into SQL statement bypassing ORM parameterized boundary.', 'HIGH', 8.5, 'CWE-89', 'CWE-89', '["SELECT\\s+.*\\s+FROM\\s+.*f[\\\"''].*\\{", "execute\\(\\s*f[\\\"'']SELECT", "raw\\(\\s*f[\\\"'']SELECT", "\\.query\\(\\s*f[\\\"'']"]'::json, 'Use parameterized queries or ORM bind parameters (e.g. cursor.execute(''SELECT ... WHERE id = :id'', {''id'': val})).', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'sast-ssrf', 'SAST', 'Server-Side Request Forgery via Outbound HTTP Client', 'Outbound HTTP request made with unvalidated user-supplied URI allowing internal subnet enumeration or cloud metadata access.', 'HIGH', 8.6, 'CWE-918', 'CWE-918', '["requests\\.(get|post)\\(\\s*request\\.", "urllib\\.request\\.urlopen\\(.*request\\."]'::json, 'Implement strict IP/domain allowlist and block private CIDR blocks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.169.254).', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'sca-full-loader-rce', 'SCA', 'Arbitrary Code Execution in PyYAML FullLoader', 'PyYAML before 5.4 processes arbitrary python tags in untrusted yaml documents allowing arbitrary execution.', 'CRITICAL', 9.8, 'CVE-2020-14343', 'CWE-502', '["pyyaml"]'::json, 'Upgrade PyYAML to version 6.0.1 or later and enforce safe_load.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'sca-prototype-pollution', 'SCA', 'Prototype Pollution in lodash Utility Core', 'lodash prior to 4.17.21 allows prototype pollution via template function when combined with untrusted inputs.', 'HIGH', 7.4, 'CVE-2021-23337', 'CWE-1321', '["lodash"]'::json, 'Upgrade package lodash to version 4.17.21 or later.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'sca-smuggling-urllib3', 'SCA', 'HTTP Request Smuggling in urllib3', 'urllib3 before 1.26.18 does not strip trailing whitespace from chunk headers, permitting request smuggling.', 'HIGH', 7.5, 'CVE-2023-45803', 'CWE-444', '["urllib3"]'::json, 'Upgrade urllib3 to version 1.26.18 or 2.0.7 or later.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'secret-aws-key', 'SECRETS', 'Exposed AWS Access Key ID', 'Permanent AWS IAM Access Key ID exposed in repository configuration or source code.', 'HIGH', 8.4, 'CWE-798', 'CWE-798', '["AKIA[0-9A-Z]{16}"]'::json, 'Deactivate IAM access key in AWS IAM Console and migrate to IAM Roles / AWS STS temporary credentials.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'secret-github-token', 'SECRETS', 'Exposed GitHub Personal Access Token', 'GitHub personal access token detected in plain text.', 'CRITICAL', 9.6, 'CWE-798', 'CWE-798', '["ghp_[0-9a-zA-Z]{36}", "github_pat_[0-9a-zA-Z_]{82}"]'::json, 'Immediately revoke personal access token via GitHub developer settings.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'secret-gitlab-token', 'SECRETS', 'Exposed GitLab Personal Access Token', 'High-privilege GitLab personal access token detected in repository files.', 'CRITICAL', 9.6, 'CWE-798', 'CWE-798', '["glpat-[0-9a-zA-Z_-]{20,}"]'::json, 'Revoke token via GitLab Project Settings -> Access Tokens. Pass as masked CI/CD environment variable.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'secret-private-key', 'SECRETS', 'Exposed Cryptographic Private Key', 'Unencrypted private key detected in repository files.', 'CRITICAL', 9.8, 'CWE-312', 'CWE-312', '["-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----"]'::json, 'Regenerate private-public keypair immediately. Store private key in hardware security module (HSM) or KMS.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO security_rules (id, rule_id, module_type, title, description, severity, cvss, cve, cwe, patterns, remediation_guidance, is_active, created_at)
VALUES (gen_random_uuid(), 'secret-stripe-key', 'SECRETS', 'Exposed Stripe Live Secret Key', 'Stripe payment processor live secret key committed in repository files.', 'CRITICAL', 9.5, 'CWE-798', 'CWE-798', '["sk_live_[0-9a-zA-Z]{24,}"]'::json, 'Roll API key in Stripe Dashboard and store key in Cloud Secret Manager.', true, NOW())
ON CONFLICT (rule_id) DO NOTHING;
