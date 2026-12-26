export type ScreenId =
  | 'system-admin'
  | 'security-admin'
  | 'scan-launcher'
  | 'live-progress'
  | 'scan-history'
  | 'scan-details'
  | 'decision-gate'
  | 'security-user'
  | 'rbac-matrix'
  | 'security-catalog'
  | 'user-management'
  | 'audit-logs'
  | 'compliance-audit'
  | 'report-center';

export type UserRole =
  | 'security-admin'
  | 'system-admin'
  | 'security-user'
  | 'auditor';

export interface SecurityModule {
  id: string;
  code: string;
  name: string;
  description: string;
  scannerEngine: string;
  defaultSla: string;
  isActive: boolean;
  category: 'CODE_ANALYSIS' | 'DYNAMIC_TESTING' | 'SUPPLY_CHAIN' | 'CREDENTIALS' | 'INFRASTRUCTURE' | 'API_SECURITY' | 'GOVERNANCE';
  linkedProjectTypesCount?: number;
  activeChecklistsCount?: number;
}

export interface ProjectType {
  id: string;
  code: string;
  name: string;
  riskTier: 'Tier 1 - Mission Critical' | 'Tier 2 - Business Impact' | 'Tier 3 - Standard Support';
  description: string;
  requiredModuleIds: string[];
  techStackTags: string[];
  baselineChecklistCount?: number;
  activeProjectsCount?: number;
  domain?: string;
  category?: string;
  aliases?: string[];
}

export interface ChecklistControlItem {
  id: string;
  title: string;
  method: 'AUTOMATED' | 'HYBRID' | 'MANUAL';
  ruleBinding?: string;
  passCriteria: string;
  remediationGuidance: string;
}

export interface SecurityChecklist {
  id: string;
  code: string;
  title: string;
  agentName?: string;
  agent_name?: string;
  projectName?: string;
  project_name?: string;
  projectId?: string;
  project_id?: string;
  category?: string;
  moduleId: string;
  moduleName: string;
  applicableProjectTypeIds: string[];
  applicableScope?: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  complianceFramework: string;
  standardRef: string;
  description: string;
  purpose: string;
  riskAddressed: string;
  requiredEvidence: string;
  defaultSelected: boolean;
  selected: boolean;
  ownerPolicySource: string;
  enforcement: 'BLOCKING' | 'WARNING' | 'INFORMATIONAL';
  status: 'ACTIVE' | 'DRAFT' | 'DEPRECATED';
  slaDays: number;
  controls: ChecklistControlItem[];
  createdAt: string;
  updatedAt: string;
  author: string;
  version: string;
}

export interface UserProfile {
  name: string;
  roleTitle: string;
  role: UserRole;
  avatarUrl: string;
  email: string;
  username?: string;
  password?: string;
}

export interface MonitoredProject {
  id: string;
  name: string;
  gitlab_url?: string;
  default_branch?: string;
  domain?: string;
  project_type?: string;
  leadArchitect: {
    name: string;
    initials: string;
    avatarColor: string;
  };
  lead_architect?: string;
  security_owner?: string;
  description?: string;
  data_classification?: string;
  environment?: string;
  review_frequency?: string;
  approval_group?: string;
  criticality_tier?: string;
  tags: string[];
  automated_engines?: {
    sast: boolean;
    dast: boolean;
    sca: boolean;
    secrets: boolean;
    iac: boolean;
  };
  baseline_compliance_sla_target?: number;
  created_at?: string;
  updated_at?: string;
  healthState: 'PASSED' | 'CRITICAL' | 'DEGRADED';
  latestScanRef: string;
  vulnVector: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  complianceScore: number;
  reportStatus: 'Pending Review' | 'Approved' | 'Staged';
  lastRun: string;
}

export interface ScanRecord {
  id: string;
  projectId?: string;
  projectName?: string;
  reportId?: string;
  profile: string;
  isNightly?: boolean;
  isLatest?: boolean;
  status: 'Completed' | 'Running' | 'Failed' | 'Cancelled';
  progress?: number;
  startedTime: string;
  duration: string;
  timestamp?: string;
  initiator?: string;
  branch?: string;
  commit?: string;
  framework?: string;
  sourceContext: {
    branch: string;
    commit: string;
    initiator: string;
    pipeline?: string;
  };
  engines: string[];
  findingsBreakdown?: {
    critical: number;
    high: number;
    medium: number;
    low?: number;
  };
  pciScore?: string;
  decision?: string;
  complianceScore?: number;
  gateThreshold?: number;
  finalReport?: any;
  final_report?: any;
  coverageLedger?: any;
  coverage_ledger?: any;
  dossiers?: {
    report_md?: string;
    findings_detail_md?: string;
    needs_validation_md?: string;
  };
  errorReason?: string;
  createdAt?: string;
}

export interface Finding {
  id: string;
  projectId?: string;
  project_id?: string;
  projectName?: string;
  project_name?: string;
  scanId?: string;
  scan_id?: string;
  rule_id?: string;
  ruleId?: string;
  cve?: string;
  cwe?: string;
  title: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MED' | 'LOW' | 'MITIGATED' | 'MEDIUM';
  cvss: number;
  module: 'SAST' | 'DAST' | 'SCA' | 'SECRETS' | 'IAC';
  state: 'NEW' | 'RECURRING' | 'UNCHANGED' | 'RESOLVED';
  affectedComponent: string;
  filePath?: string;
  file_path?: string;
  lineNumber?: number;
  line_number?: number;
  remediationSla: string;
  status: 'Open' | 'Triaged' | 'In Remediation' | 'Mitigated' | 'Exception Approved' | 'Under Review';
  assignee?: string;
  codeSnippet?: string;
  code_snippet?: string;
  remediation?: string;
  compensatingControl?: string;
  remediationGuidance?: string;
  // Sentinel 3-Verdict Governance & Adversarial Verification Fields
  verdict?: 'CONFIRMED' | 'NEEDS_VALIDATION' | 'REJECTED';
  proofOfExploit?: string;
  proof_of_exploit?: string;
  rejectionReason?: string;
  rejection_reason?: string;
  unresolvedFact?: string;
  unresolved_fact?: string;
  is_poc_verified?: boolean;
  isPocVerified?: boolean;
  reachability?: 'DIRECT_EXTERNAL' | 'INTERNAL_ONLY' | 'THEORETICAL' | 'UNREACHABLE';
}

export interface DecisionGateData {
  reportId: string;
  title: string;
  project: string;
  author: string;
  reviewer: string;
  decisionSla: string;
  decisionRiskScore: number;
  controlVerification: {
    met: number;
    total: number;
    percent: number;
  };
  unresolvedVulns: {
    critical: number;
    high: number;
    medium: number;
    compensatingControlsCount: number;
  };
  auditPassMargin: number;
  requiredMargin: number;
  status: 'Under Review' | 'Approved' | 'Changes Requested' | 'Risk Accepted' | 'Rejected';
}

export interface ProjectGateDossier {
  projectId: string;
  projectName: string;
  reportId: string;
  framework: string;
  frameworkVersion: string;
  gateTitle: string;
  status: 'Under Review' | 'Approved' | 'Changes Requested' | 'Risk Accepted' | 'Rejected';
  decisionSla: string;
  leadArchitect: string;
  reviewer: string;
  complianceScore: number;
  auditPassMargin: number;
  requiredMargin: number;
  branch: string;
  commitHash: string;
  controlsMet: number;
  controlsTotal: number;
  unresolvedVulns: {
    critical: number;
    high: number;
    medium: number;
    compensatingControlsCount: number;
  };
  findings: {
    id: string;
    title: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
    cve?: string;
    cwe: string;
    cvss: number;
    module: string;
    status: string;
    mitigation: string;
    affectedComponent: string;
  }[];
  compensatingControls: {
    id: string;
    type: string;
    description: string;
    evidenceRef: string;
    status: 'ACTIVE' | 'PENDING_VERIFICATION' | 'EXPIRED';
    expiresAt: string;
  }[];
  evidenceFiles: {
    name: string;
    size: string;
    type: string;
    sha256: string;
  }[];
  comments: {
    id: number;
    author: string;
    time: string;
    avatar: string;
    avatarBg: string;
    text: string;
    ruleCode?: string;
  }[];
}

export interface RbacCapability {
  name: string;
  code: string;
  scopeGroup: string;
  systemAdmin: string;
  securityAdmin: string;
  securityUser: string;
  auditorUser: string;
  actionTags: string[];
}

export interface CodeSuggestionItem {
  findingId: string;
  title: string;
  cwe: string;
  cve?: string;
  filePath: string;
  language: 'typescript' | 'python' | 'go' | 'dockerfile' | 'yaml' | 'sql';
  vulnerabilityDescription: string;
  whyVulnerable: string;
  whyFixWorks: string;
  currentStrategy: string;
  availableStrategies: {
    id: string;
    label: string;
    description: string;
    code: string;
    diffSnippet: {
      type: 'del' | 'add' | 'context';
      line: number;
      text: string;
    }[];
  }[];
  originalVulnerableCode: string;
  activeSuggestedCode: string;
  testVerificationSnippet: string;
  ruleReference: string;
  lastModifiedBy?: string;
  isCustomized?: boolean;
}

export interface SystemUser {
  id: string;
  username?: string;
  password?: string;
  name: string;
  email: string;
  avatarUrl?: string;
  role: UserRole | 'service-account';
  roleTitle: string;
  status: 'ACTIVE' | 'SUSPENDED' | 'PROVISIONING';
  mfaEnabled: boolean;
  lastActive: string;
  apiTokensCount: number;
  department: string;
}

export interface SystemWorkerNode {
  id: string;
  name: string;
  type: 'SAST_WORKER' | 'DAST_WORKER' | 'SCA_WORKER' | 'FUZZ_NODE' | 'OPA_GATEWAY' | 'QUEUE_BROKER';
  ip: string;
  status: 'HEALTHY' | 'BUSY' | 'DEGRADED' | 'STANDBY';
  cpu: number;
  memory: number;
  activeJobs: number;
  uptime: string;
  version: string;
}

export interface ScannerIntegration {
  id: string;
  name: string;
  category: string;
  engineVersion: string;
  status: 'CONNECTED' | 'UPDATING' | 'ERROR' | 'STANDBY';
  lastSync: string;
  dailyRuns: number;
  avgExecutionMs: number;
}

export interface SystemAuditEvent {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  target: string;
  status: 'SUCCESS' | 'WARNING' | 'FAILED';
  ipAddress: string;
  digest: string;
  projectId?: string;
  projectName?: string;
  category?: 'SECURITY_SCAN' | 'DECISION_GATE' | 'POLICY_CHANGE' | 'ACCESS_CONTROL' | 'INFRASTRUCTURE' | 'CODE_REMEDIATION';
}

export interface SecurityReport {
  id: string;
  title: string;
  description: string;
  category: 'REGULATORY' | 'EXECUTIVE' | 'TECHNICAL_AST' | 'AUDIT_LEDGER';
  categoryLabel: string;
  projectId: string;
  projectName: string;
  framework?: string;
  format: 'PDF' | 'JSON' | 'CSV';
  fileSize: string;
  classification: 'RESTRICTED' | 'CONFIDENTIAL' | 'INTERNAL';
  generatedBy: string;
  generatedRole: string;
  generatedDate: string;
  sha256Digest: string;
  status: 'VERIFIED' | 'READY' | 'EXPIRING_SOON';
  summaryMetrics: {
    score?: number;
    controlsPassed?: number;
    controlsTotal?: number;
    criticalFindings?: number;
    highFindings?: number;
    mediumFindings?: number;
    lowFindings?: number;
  };
  executiveSummary: string;
  highlights: string[];
  scanId?: string;
  scan_id?: string;
  confirmedFindings?: any[];
  findings?: any[];
}


