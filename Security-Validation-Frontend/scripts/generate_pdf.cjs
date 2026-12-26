const PDFDocument = require('pdfkit');
const fs = require('fs');
const path = require('path');

const doc = new PDFDocument({
  size: 'A4',
  margins: { top: 50, bottom: 50, left: 50, right: 50 },
  bufferPages: true,
  autoFirstPage: true
});

const outputPath = path.join(__dirname, '../public/SENTINEL_BACKEND_ARCHITECTURE_SPECIFICATION.pdf');
const writeStream = fs.createWriteStream(outputPath);
doc.pipe(writeStream);

// Color Palette
const COLORS = {
  primary: '#0B57D0',       // Cobalt Blue
  primaryDark: '#042B69',
  secondary: '#00875A',     // Green
  accent: '#7C3AED',        // Purple
  darkBg: '#0F172A',        // Slate 900
  lightBg: '#F8FAFC',
  cardBg: '#F1F5F9',
  border: '#CBD5E1',
  text: '#1E293B',
  textMuted: '#64748B',
  white: '#FFFFFF',
  warning: '#D97706',
  error: '#DC2626'
};

function drawHeader(title) {
  doc.save();
  doc.rect(50, 40, doc.page.width - 100, 1).fill(COLORS.border);
  doc.font('Helvetica-Bold').fontSize(8).fillColor(COLORS.textMuted);
  doc.text('SENTINEL DEVSECOPS • BACKEND ARCHITECTURE & WIREFRAME SPECIFICATION', 50, 28);
  doc.text('CONFIDENTIAL • V2.4.0', doc.page.width - 200, 28, { align: 'right', width: 150 });
  doc.restore();
}

function checkPageSpace(needed = 80) {
  if (doc.y + needed > doc.page.height - 60) {
    doc.addPage();
    drawHeader();
    doc.y = 60;
  }
}

function sectionTitle(number, title) {
  checkPageSpace(60);
  doc.moveDown(0.8);
  const currentY = doc.y;
  
  // Left color accent bar
  doc.save();
  doc.rect(50, currentY, 4, 18).fill(COLORS.primary);
  doc.restore();

  doc.font('Helvetica-Bold').fontSize(14).fillColor(COLORS.primaryDark);
  doc.text(`${number}. ${title}`, 60, currentY + 1);
  doc.moveDown(0.6);
}

function subSectionTitle(title) {
  checkPageSpace(40);
  doc.font('Helvetica-Bold').fontSize(11).fillColor(COLORS.text);
  doc.text(title, { indent: 10 });
  doc.moveDown(0.3);
}

function bodyText(text, options = {}) {
  checkPageSpace(30);
  doc.font('Helvetica').fontSize(9.5).fillColor(COLORS.text).lineGap(2.5);
  doc.text(text, { indent: options.indent || 10, align: options.align || 'left', ...options });
  doc.moveDown(0.4);
}

function bullet(title, description) {
  checkPageSpace(30);
  doc.font('Helvetica-Bold').fontSize(9.5).fillColor(COLORS.primary);
  doc.text('• ' + title + ': ', { indent: 15, continued: true });
  doc.font('Helvetica').fillColor(COLORS.text);
  doc.text(description);
  doc.moveDown(0.2);
}

function drawBox(contentCallback, height = 70, bgColor = COLORS.cardBg, borderColor = COLORS.border) {
  checkPageSpace(height + 20);
  const startY = doc.y;
  const startX = 50;
  const width = doc.page.width - 100;

  doc.save();
  doc.rect(startX, startY, width, height).fillAndStroke(bgColor, borderColor);
  doc.restore();

  doc.y = startY + 8;
  doc.x = startX + 12;
  contentCallback(startX + 12, startY + 8, width - 24);
  doc.y = startY + height + 10;
  doc.x = 50;
}

// ==========================================
// 1. COVER PAGE / HERO
// ==========================================
doc.save();
doc.rect(0, 0, doc.page.width, 180).fill(COLORS.darkBg);
doc.restore();

doc.font('Helvetica-Bold').fontSize(24).fillColor(COLORS.white);
doc.text('SENTINEL PLATFORM', 50, 45);

doc.font('Helvetica-Bold').fontSize(15).fillColor('#60A5FA');
doc.text('Autonomous Multi-Agent Backend Architecture & Wireframe Specification', 50, 78);

doc.font('Helvetica').fontSize(10).fillColor('#94A3B8');
doc.text('High-Concurrency DevSecOps Engine with Python, LangGraph, PostgreSQL 16 & Redis 7.2', 50, 102);

// Metadata Badges on Cover
doc.rect(50, 130, 110, 22).fillAndStroke('#1E293B', '#334155');
doc.font('Helvetica-Bold').fontSize(8).fillColor('#38BDF8');
doc.text('VERSION: 2.4.0 PROD', 58, 137);

doc.rect(170, 130, 110, 22).fillAndStroke('#1E293B', '#334155');
doc.font('Helvetica-Bold').fontSize(8).fillColor('#4ADE80');
doc.text('CLUSTER: PROD-EAST-01', 178, 137);

doc.rect(290, 130, 140, 22).fillAndStroke('#1E293B', '#334155');
doc.font('Helvetica-Bold').fontSize(8).fillColor('#F472B6');
doc.text('PARADIGM: DUAL-LENS AI', 298, 137);

doc.y = 205;

// Document Control Box
drawBox((x, y, w) => {
  doc.font('Helvetica-Bold').fontSize(10).fillColor(COLORS.primaryDark);
  doc.text('DOCUMENT SCOPE & EXECUTIVE INTENT');
  doc.font('Helvetica').fontSize(8.5).fillColor(COLORS.text).moveDown(0.2);
  doc.text('This specification details the comprehensive distributed back-end engineering architecture powering the Sentinel frontend. It defines the Centralized Agent Orchestrator, the specialized dual-lens sub-agents (SAST, DAST, SCA, Secrets, IaC), the PostgreSQL relational and vector schemas, Redis high-load streaming topology, and cryptographic decision gate mechanics.');
}, 65);

// ==========================================
// 2. SECTION 1: DOMAIN ENTITIES & SCREEN MAPPING
// ==========================================
sectionTitle('1', 'Frontend Screen to Backend Microservice Matrix');

bodyText('The Sentinel platform features 10 core interfaces requiring high-throughput REST, WebSocket streaming, and asynchronous event bus coordination:');

const screens = [
  { name: 'System Admin Console (/system-admin)', svc: 'system-admin-service', desc: 'Cluster monitoring, worker nodes warm reboot, 5-point self-test diagnostics, and policy enforcement toggles.' },
  { name: 'Security Admin Dashboard (/security-admin)', svc: 'catalog-project-service', desc: 'Portfolio vulnerability vectors, compliance scores, project health indicators, and onboarding drawers.' },
  { name: 'Scan Launcher (/scan-launcher)', svc: 'scan-orchestrator-service', desc: 'Git / OCI repository endpoints, multi-engine toggle, framework checklists selection, and scan dispatch.' },
  { name: 'Live Progress Terminal (/live-progress)', svc: 'telemetry-service (WebSocket)', desc: 'Real-time stdout/stderr log streaming, 5-phase DAG pipeline progress, and auto-advancing terminal.' },
  { name: 'Scan Details & Findings (/scan-details)', svc: 'ai-agent-service & orchestrator', desc: 'Granular CVE/CWE triage, AST code snippets, dual-lens checklist vs novel classification, and patches.' },
  { name: 'Decision Gate & Audit (/decision-gate)', svc: 'gate-audit-service', desc: 'Dual-custody cryptographic approval, risk score margins, compensating control links, and audit ledger.' },
  { name: 'Security Catalog (/security-catalog)', svc: 'catalog-project-service', desc: 'Security modules (SAST, DAST, SCA, Secrets, IaC), Project Types (Tier 1/2/3), and ASVS/PCI checklists.' },
  { name: 'RBAC Permission Matrix (/rbac-matrix)', svc: 'auth-rbac-service (OPA)', desc: 'Granular role definitions for System Admin, Security Admin, Security User, and Auditor with runtime simulation.' }
];

screens.forEach(s => {
  bullet(s.name, `${s.desc} [Service: ${s.svc}]`);
});

// ==========================================
// 3. SECTION 2: BACKEND TOPOLOGY & WIREFRAME
// ==========================================
sectionTitle('2', 'Distributed Microservice Architecture Wireframe');

bodyText('The backend architecture is organized in decoupled modular tiers connected through an event-driven Redis 7.2 backbone and unified PostgreSQL 16 persistence.');

drawBox((x, y, w) => {
  doc.font('Courier-Bold').fontSize(7.5).fillColor(COLORS.text);
  const diagram = [
    '+---------------------------------------------------------------------------------------+',
    '|                         TRAEFIK / ENVOY API GATEWAY LAYER                             |',
    '|   * TLS 1.3 Termination    * JWT / FIDO2 Auth Validation    * Sliding Rate Limiting   |',
    '+-------------------------------------------+-------------------------------------------+',
    '                                            |',
    '        +-------------------+---------------+-------------------+-------------------+',
    '        v                   v                                   v                   v',
    '  +-------------+     +-------------+                     +-------------+     +-------------+',
    '  | AUTH / RBAC |     |  PROJECT &  |                     | AI AGENT    |     | DECISION    |',
    '  | SERVICE     |     |  CATALOG    |                     | (LANGGRAPH) |     | GATE & AUDIT|',
    '  +------+------+     +------+------+                     +------+------+     +------+------+',
    '         |                   |                                   |                   |',
    '         +-------------------+-----------------+-----------------+-------------------+',
    '                                               |',
    '                                               v',
    '                           +---------------------------------------+',
    '                           |          REDIS 7.2 CLUSTER            |',
    '                           |  * Redis Streams (Scan Task Queue)    |',
    '                           |  * Redis Pub/Sub (Live WebSockets)    |',
    '                           |  * Distributed Redlock Mutex          |',
    '                           +-------------------+-------------------+',
    '                                               |',
    '                 +-----------------------------+-----------------------------+',
    '                 v                                                           v',
    '    +--------------------------+                               +--------------------------+',
    '    | EPHEMERAL WORKERS: SAST  |                               | EPHEMERAL WORKERS: DAST  |',
    '    | Semgrep AST + SonarQube  |                               | OWASP ZAP + Nuclei Fuzz  |',
    '    +--------------------------+                               +--------------------------+'
  ];
  diagram.forEach((line, idx) => {
    doc.text(line, x, y + (idx * 9));
  });
}, 175);

// ==========================================
// 4. SECTION 3: CENTRALIZED ORCHESTRATOR & DUAL-LENS AGENTS
// ==========================================
sectionTitle('3', 'Centralized Orchestrator & Dual-Lens Autonomous Agents');

bodyText('To satisfy enterprise governance while defending against unknown attacks, Sentinel implements a LangGraph Supervisor Orchestrator managing specialized sub-agents with Dual-Lens analysis:');

subSectionTitle('A. Lens A — Checklist Conformance Verification (Mapped Rules)');
bullet('Scope', 'Evaluates code against explicit compliance checklists mapped to the project tier (e.g. OWASP ASVS 4.0, PCI-DSS v4.0 Requirement 6.2, SOC2 Type II).');
bullet('Output', 'Outputs binary pass/violation states for each control item and calculates the Audit Pass Margin.');

subSectionTitle('B. Lens B — Autonomous Novel & Zero-Day Vulnerability Hunter');
bullet('Scope', 'Actively inspects code for unlisted flaws, business logic bugs, and architectural vulnerabilities that standard checklists do NOT include.');
bullet('Examples', 'Async concurrency double-spend race conditions in financial ledger endpoints, Blind SSRF in image parsers, and supply chain implants in postinstall.js scripts.');
bullet('Output', 'Classified as UNLISTED_NOVEL_RISK with independent CVSS 3.1 vectors, enabling SecOps leads to promote them to permanent checklist controls.');

subSectionTitle('C. Specialized Sub-Agents Overview');
bullet('SAST Agent', 'Executes deep AST code parsing with Semgrep and SonarQube. Tests parameterized queries and discovers inter-procedural logic oversights.');
bullet('DAST Agent', 'Executes OWASP ZAP and Nuclei crawlers. Validates TLS/HSTS headers (Lens A) and fuzzes undocumented API parameters for BOLA/IDOR (Lens B).');
bullet('SCA Agent', 'Trivy and Syft dependency auditor. Validates licenses (Lens A) and catches typosquatted packages with malicious telemetry hooks (Lens B).');
bullet('Secrets Agent', 'TruffleHog and Shannon Entropy evaluator detecting hardcoded tokens, private keys, and obfuscated Base64 credentials.');
bullet('IaC Agent', 'Checkov and OPA Rego validator checking Kubernetes, Terraform, and Dockerfiles against CIS benchmarks.');

// ==========================================
// 5. SECTION 4: LANGGRAPH MULTI-AGENT STATE MACHINE
// ==========================================
sectionTitle('4', 'LangGraph Multi-Agent Architecture & State Machine');

bodyText('The centralized orchestrator is implemented as a stateful cyclical LangGraph StateGraph in Python 3.12:');

drawBox((x, y, w) => {
  doc.font('Courier').fontSize(7.5).fillColor(COLORS.text);
  const codeLines = [
    'class CentralOrchestratorState(TypedDict):',
    '    scan_id: str; project_id: str; enabled_modules: List[str]',
    '    active_checklists: List[Dict[str, Any]]',
    '    sast_results: List[UnifiedFinding]; dast_results: List[UnifiedFinding]',
    '    sca_results: List[UnifiedFinding]; secrets_results: List[UnifiedFinding]',
    '    all_findings: List[UnifiedFinding]',
    '    checklist_compliance_score: float; novel_vulnerabilities_count: int',
    '    final_gate_status: str  # APPROVED | ACTION_REQUIRED | BLOCKED',
    '',
    '# LangGraph Assembly & Fan-Out Workflow',
    'workflow = StateGraph(CentralOrchestratorState)',
    'workflow.add_node("sast_agent", sast_agent_node)',
    'workflow.add_node("dast_agent", dast_agent_node)',
    'workflow.add_node("sca_agent", sca_agent_node)',
    'workflow.add_node("orchestrator_synthesis", central_orchestrator_synthesis_node)',
    '',
    'workflow.set_entry_point("sast_agent")',
    'workflow.add_edge("sast_agent", "dast_agent")',
    'workflow.add_edge("dast_agent", "sca_agent")',
    'workflow.add_edge("sca_agent", "orchestrator_synthesis")',
    'workflow.add_edge("orchestrator_synthesis", END)'
  ];
  codeLines.forEach((line, idx) => {
    doc.text(line, x, y + (idx * 8.5));
  });
}, 175);

// ==========================================
// 6. SECTION 5: POSTGRESQL SCHEMA (DDL)
// ==========================================
sectionTitle('5', 'PostgreSQL Relational & Vector Data Model');

bodyText('PostgreSQL 16 is structured with declarative monthly range partitioning for high-volume scan records and dual-lens findings:');

bullet('Partitioned Scan Records', 'scan_records partitioned by created_at range. Stores execution phases, timings, engine lists, and S3 artifact links.');
bullet('Dual-Lens Findings Table', 'findings table includes is_checklist_mapped (boolean), matched_checklist_code, novelty_rationale, and pgvector embeddings.');
bullet('Cryptographic Audit Ledger', 'audit_events maintains SHA-256 chained digests: digest = SHA256(timestamp || actor || action || previous_digest).');

// ==========================================
// 7. SECTION 6: HIGH-LOAD SCALABILITY & PERFORMANCE
// ==========================================
sectionTitle('6', 'Enterprise Load Distribution & Scalability Strategy');

bodyText('To handle enterprise workloads with thousands of parallel CI/CD pipeline triggers:');

bullet('Kubernetes Event-Driven Autoscaling (KEDA)', 'Scanner pods scale dynamically from 0 to 64 ephemeral pods based on Redis Stream depth (XPENDING count).');
bullet('PgBouncer Transaction Pooling', 'Supports 5,000+ simultaneous client sessions over a connection pool of 100 backend PostgreSQL connections.');
bullet('Redis Semantic LLM Cache', 'Cached vulnerability embeddings prevent redundant LLM reasoning on previously verified code snippets, cutting latency by 90%.');
bullet('S3 / Cloud Storage Offloading', 'Multi-megabyte raw SARIF dumps, CycloneDX SBOMs, and PCAP logs bypass the database and stream directly to S3 with signed URIs.');

// ==========================================
// 8. SECTION 7: REST & WEBSOCKET API CONTRACTS
// ==========================================
sectionTitle('7', 'Key API Route Specifications');

bullet('POST /api/v1/scans/launch', 'Accepts Git URI, selected modules, and compliance frameworks. Dispatches job to Redis Streams and returns scanId.');
bullet('WS /api/v1/scans/{id}/live-stream', 'WebSocket endpoint streaming live terminal output line by line directly to the LiveValidationProgress screen.');
bullet('POST /api/v1/gate/{reportId}/decision', 'Dual-custody gate sign-off (Approve, Exception, Reject). Appends cryptographically verified audit ledger event.');
bullet('POST /api/v1/system/diagnostics', 'Executes real-time latency ping across OPA, Redis broker, PostgreSQL, and Ephemeral Pod pools.');

// ==========================================
// FINALIZE & PAGE NUMBERING
// ==========================================
const range = doc.bufferedPageRange();
for (let i = range.start; i < range.start + range.count; i++) {
  doc.switchToPage(i);
  drawHeader();

  // Footer
  doc.save();
  doc.rect(50, doc.page.height - 35, doc.page.width - 100, 1).fill(COLORS.border);
  doc.font('Helvetica').fontSize(8).fillColor(COLORS.textMuted);
  doc.text('Sentinel DevSecOps Architecture Specification', 50, doc.page.height - 28);
  doc.text(`Page ${i + 1} of ${range.count}`, doc.page.width - 150, doc.page.height - 28, { align: 'right', width: 100 });
  doc.restore();
}

doc.end();

writeStream.on('finish', () => {
  console.log('PDF Generated Successfully at:', outputPath);
});
