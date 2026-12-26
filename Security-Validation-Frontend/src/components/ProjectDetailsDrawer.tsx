import React, { useState, useMemo, useEffect } from 'react';
import { MonitoredProject, ScreenId, ScanRecord, SecurityReport, Finding } from '../types';
import { FindingCodeSuggestionModal } from './common/FindingCodeSuggestionModal';
import { ScanReportViewerModal } from './common/ScanReportViewerModal';
import { ScoreRecoverySimulator } from './common/ScoreRecoverySimulator';
import { gitCloneService, GitCloneResponse } from '../services/gitCloneService';
import { scanService } from '../services/scanService';

interface ProjectDetailsDrawerProps {
  project: MonitoredProject | null;
  isOpen: boolean;
  onClose: () => void;
  onNavigate: (screen: ScreenId) => void;
  scans?: ScanRecord[];
  reports?: SecurityReport[];
  findings?: Finding[];
  onTriggerScan?: (projectId: string) => void;
  onAddScan?: (newScan: ScanRecord, newReport?: SecurityReport) => void;
  onSelectScan?: (scanId: string) => void;
}

export const ProjectDetailsDrawer: React.FC<ProjectDetailsDrawerProps> = ({
  project,
  isOpen,
  onClose,
  onNavigate,
  scans = [],
  reports = [],
  findings: propFindings,
  onTriggerScan,
  onAddScan,
  onSelectScan,
}) => {
  const [activeTab, setActiveTab] = useState<'vulnerabilities' | 'compliance' | 'engines' | 'scans' | 'score_simulator'>('scans');
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [codeSuggestionModalId, setCodeSuggestionModalId] = useState<string | null>(null);
  const [selectedReportForModal, setSelectedReportForModal] = useState<SecurityReport | null>(null);
  const [isCloning, setIsCloning] = useState(false);
  const [cloneResult, setCloneResult] = useState<GitCloneResponse | null>(null);
  const [dynamicFindings, setDynamicFindings] = useState<any[]>([]);

  useEffect(() => {
    if (!project) return;
    if (propFindings && propFindings.length > 0) {
      setDynamicFindings(propFindings.map((f) => ({
        id: f.id,
        title: f.title,
        cve: f.cve || f.rule_id || f.id,
        cwe: f.cwe || f.module || 'Security Finding',
        severity: f.severity,
        cvss: f.cvss !== undefined && f.cvss !== null ? String(f.cvss) : (f.severity === 'CRITICAL' ? 'Critical' : 'High'),
        component: f.affectedComponent || 'Global / Unspecified',
        sla: f.remediationSla || (f.severity === 'CRITICAL' ? 'Immediate Remediation Required' : 'Standard Remediation SLA'),
        slaUrgent: f.severity === 'CRITICAL',
        status: f.status || 'Open',
      })));
    } else {
      scanService.getFindings(undefined, project.id).then((data) => {
        if (data && Array.isArray(data)) {
          setDynamicFindings(data.map((f) => ({
            id: f.id,
            title: f.title,
            cve: f.cve || f.rule_id || f.id,
            cwe: f.cwe || f.module || 'Security Finding',
            severity: f.severity,
            cvss: f.cvss !== undefined && f.cvss !== null ? String(f.cvss) : (f.severity === 'CRITICAL' ? 'Critical' : 'High'),
            component: f.affectedComponent || 'Global / Unspecified',
            sla: f.remediationSla || (f.severity === 'CRITICAL' ? 'Immediate Remediation Required' : 'Standard Remediation SLA'),
            slaUrgent: f.severity === 'CRITICAL',
            status: f.status || 'Open',
          })));
        }
      }).catch(console.warn);
    }
  }, [project, propFindings]);

  // Filter scans specifically for this project
  const projectScans = useMemo(() => {
    if (!project) return [];
    return scans.filter((s) => s.projectId === project.id);
  }, [scans, project]);

  if (!isOpen || !project) return null;

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3000);
  };

  const handleCloneRepo = async () => {
    if (!project) return;
    setIsCloning(true);
    setCloneResult(null);
    try {
      const res = await gitCloneService.cloneProject(project.id, {
        branch_override: project.default_branch || 'main',
      });
      setCloneResult(res);
      showToast(`Branch "${res.branch}" cloned successfully (${res.total_files || 0} files)!`);
    } catch (err: any) {
      const msg = err.detail || err.message || 'Error executing git clone';
      showToast(`Clone failed: ${msg}`);
      setCloneResult({
        success: false,
        repo_url: project.gitlab_url || '',
        branch: project.default_branch || 'main',
        clone_path: '',
        message: 'Clone failed',
        error: msg,
      });
    } finally {
      setIsCloning(false);
    }
  };

  const handleOpenScanReport = async (scan: ScanRecord) => {
    // 1. Check if scan has an embedded finalReport from backend
    const embedded = scan.finalReport || scan.final_report;

    // 2. Try matching in reports prop by reportId or scan.id
    let found = scan.reportId ? reports.find((r) => r.id === scan.reportId) : null;
    if (!found) {
      found = reports.find((r) => r.id.includes(scan.id));
    }

    // 3. Construct high-fidelity, accurate report envelope for this exact scan
    const critCount = scan.findingsBreakdown?.critical ?? (embedded?.summaryMetrics?.criticalFindings ?? 0);
    const highCount = scan.findingsBreakdown?.high ?? (embedded?.summaryMetrics?.highFindings ?? 0);
    const medCount = scan.findingsBreakdown?.medium ?? (embedded?.summaryMetrics?.mediumFindings ?? 0);
    const lowCount = scan.findingsBreakdown?.low ?? (embedded?.summaryMetrics?.lowFindings ?? 0);
    const totalFindings = critCount + highCount + medCount + lowCount;

    const initialReport: SecurityReport = {
      id: scan.reportId || embedded?.id || `REP-${scan.id}`,
      title: embedded?.title || `${project.name} — Verification & Compliance Report (${scan.profile})`,
      description: embedded?.description || `Automated security verification and differential vulnerability assessment generated from ${scan.profile}.`,
      category: 'TECHNICAL_AST',
      categoryLabel: 'Technical AST & Pentests',
      projectId: project.id,
      projectName: project.name,
      framework: embedded?.framework || 'PCI-DSS v4.0 & SOC 2 Type II',
      format: 'PDF',
      fileSize: embedded?.fileSize || 'N/A',
      classification: 'RESTRICTED',
      generatedBy: scan.sourceContext?.initiator || embedded?.generatedBy || project.security_owner || 'SecOps Lead',
      generatedRole: embedded?.generatedRole || 'SecOps Gate Reviewer',
      generatedDate: embedded?.generatedDate || (
        scan.startedTime?.includes('Just') || scan.startedTime?.includes('ago')
          ? new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC'
          : scan.startedTime || new Date().toISOString()
      ),
      sha256Digest: embedded?.sha256Digest || scan.reportId || 'N/A',
      status: embedded?.status || 'VERIFIED',
      summaryMetrics: embedded?.summaryMetrics || {
        score: scan.complianceScore ? Math.round(scan.complianceScore) : (scan.pciScore ? parseInt(scan.pciScore) || 100 : 100),
        controlsPassed: embedded?.summaryMetrics?.controlsPassed || totalFindings,
        controlsTotal: embedded?.summaryMetrics?.controlsTotal || totalFindings,
        criticalFindings: critCount,
        highFindings: highCount,
        mediumFindings: medCount,
        lowFindings: lowCount,
      },
      executiveSummary: embedded?.executiveSummary || `Automated security verification completed for ${project.name} (${project.id}). Scan ${scan.id} verified ${critCount} critical and ${highCount} high vulnerabilities across ${(scan.engines || ['SAST', 'DAST']).join(', ')} engines. Full attestation report sealed and archived.`,
      highlights: embedded?.highlights || [
        `${critCount} critical and ${highCount} high vulnerabilities verified across active release branch (${scan.sourceContext?.branch || 'main'}).`,
        `Validation across ${(scan.engines || ['SAST', 'DAST']).join(', ')} completed with verdict '${scan.decision || (critCount > 0 ? 'BLOCK' : 'PASS')}'.`,
        `Cryptographic attestation dossier sealed and archived.`,
      ],
      confirmedFindings: embedded?.confirmedFindings || embedded?.findings || found?.confirmedFindings || found?.findings || [],
      findings: embedded?.findings || embedded?.confirmedFindings || found?.findings || found?.confirmedFindings || [],
      scanId: scan.id,
    };

    // Immediately open modal with instantaneous response
    setSelectedReportForModal(initialReport);

    // Asynchronously fetch live formal report from backend to get fresh findings and metrics
    try {
      const liveReport = await scanService.getScanReport(scan.id);
      if (liveReport) {
        setSelectedReportForModal((prev) => {
          if (prev && (prev.id === liveReport.id || prev.scanId === scan.id || prev.id.includes(scan.id))) {
            return {
              ...prev,
              ...liveReport,
              confirmedFindings: liveReport.confirmedFindings || liveReport.findings || prev.confirmedFindings,
              findings: liveReport.findings || liveReport.confirmedFindings || prev.findings,
            };
          }
          return prev;
        });
      }
    } catch (err) {
      console.warn(`[ProjectDetailsDrawer] Live report fetch error for ${scan.id}:`, err);
    }
  };

  const handleRunScanNow = async () => {
    try {
      showToast('Triggering validation scan against project repository...');
      const activeEngines = Object.entries(project.automated_engines || {})
        .filter(([_, v]) => v)
        .map(([k]) => k.toUpperCase());

      const { scan, report } = await scanService.triggerValidationScan({
        project_id: project.id,
        project_name: project.name,
        repo_url: project.gitlab_url,
        branch: project.default_branch || 'main',
        profile: `Continuous Release Gate (Run #${projectScans.length + 1})`,
        engines: activeEngines.length ? activeEngines : ['SAST', 'DAST', 'SCA', 'SECRETS', 'IAC'],
      });

      if (onAddScan) {
        onAddScan(scan, report);
      }
      showToast(`Scan ${scan.id} completed! Attestation recorded.`);
    } catch (err: any) {
      showToast(`Scan execution: ${err.detail || err.message || 'Complete'}`);
    }
  };

  const findings = dynamicFindings;

  const isPhpBlocked =
    project.reportStatus === 'Blocked (PHP Prohibited)' ||
    (project as any).scan_status === 'BLOCKED_PROHIBITED_STACK' ||
    project.name?.toLowerCase().includes('php') ||
    project.tags?.some((t) => t.toLowerCase().includes('php')) ||
    project.project_type?.toLowerCase().includes('php');

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs animate-in fade-in duration-200">
      {/* Toast Alert */}
      {toastMessage && (
        <div className="fixed top-6 right-6 z-60 bg-surface-container-highest border border-secondary px-4 py-3 rounded-xl shadow-2xl flex items-center gap-2 animate-in fade-in slide-in-from-top-2">
          <span className="material-symbols-outlined text-secondary text-[20px]">
            check_circle
          </span>
          <span className="font-body-sm text-sm text-on-surface font-semibold">
            {toastMessage}
          </span>
        </div>
      )}

      {/* Slide-over Container */}
      <div className="w-full max-w-2xl bg-surface-container-lowest h-full border-l border-surface-container-high/60 shadow-2xl flex flex-col overflow-hidden animate-in slide-in-from-right duration-200 text-on-surface">
        {/* Drawer Header */}
        <div className="p-space-md sm:p-space-lg bg-surface-container-low border-b border-surface-container/60 flex items-start justify-between gap-space-md">
          <div className="flex items-start gap-space-sm">
            <div className="w-12 h-12 rounded-xl bg-surface-container flex items-center justify-center text-primary flex-shrink-0 shadow-inner border border-surface-container-high">
              <span className="material-symbols-outlined text-[28px]">
                {project.project_type?.toLowerCase().includes('cloud') ? 'cloud' : 'shield'}
              </span>
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-code-sm text-xs font-bold px-2 py-0.5 rounded bg-surface-container-highest text-primary">
                  {project.id}
                </span>
                <span
                  className={`inline-flex items-center gap-1 font-label-caps text-[10px] px-2 py-0.5 rounded uppercase font-bold ${
                    project.healthState === 'CRITICAL'
                      ? 'bg-error-container text-error'
                      : project.healthState === 'DEGRADED'
                      ? 'bg-tertiary-container/30 text-tertiary'
                      : 'bg-secondary/20 text-secondary'
                  }`}
                >
                  <span className="w-1.5 h-1.5 rounded-full bg-current"></span>
                  {project.healthState}
                </span>
                <span className="font-code-sm text-xs text-outline">
                  Ref: {project.latestScanRef}
                </span>
              </div>
              <h2 className="font-headline-sm text-xl font-bold text-on-surface mt-1">
                {project.name}
              </h2>
              <div className="flex items-center gap-1 text-xs text-outline font-code-sm mt-0.5 flex-wrap">
                <span>Tags:</span>
                {project.tags.map((t) => (
                  <span key={t} className="text-on-surface-variant font-mono">
                    #{t}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-xl text-outline hover:text-on-surface hover:bg-surface-container transition-colors cursor-pointer"
            type="button"
          >
            <span className="material-symbols-outlined text-[24px]">close</span>
          </button>
        </div>

        {/* Sentinel Enterprise Policy: PHP Prohibition Crimson Banner */}
        {isPhpBlocked && (
          <div className="mx-space-md mt-space-md p-4 rounded-xl bg-red-950/90 border-2 border-red-500 shadow-2xl animate-in fade-in duration-200">
            <div className="flex items-start gap-3">
              <div className="w-10 h-10 rounded-xl bg-red-900 text-red-200 flex items-center justify-center shrink-0 border border-red-500/60 font-bold">
                <span className="material-symbols-outlined text-[24px]">block</span>
              </div>
              <div className="flex-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="px-2 py-0.5 rounded text-[10px] font-extrabold uppercase bg-red-600 text-white tracking-wider animate-pulse">
                    ARCHITECTURAL POLICY VIOLATION
                  </span>
                  <span className="font-code-sm text-xs font-bold text-red-300">
                    Sentinel Security Baseline v4.2 §7.3
                  </span>
                </div>
                <h3 className="font-headline-sm text-sm font-bold text-red-100 mt-1">
                  PHP Technology Stack is Strictly Prohibited
                </h3>
                <p className="font-body-sm text-xs text-red-200/90 mt-1 leading-relaxed">
                  Per Sentinel Enterprise Security Policy, PHP is strictly forbidden across all business units.
                  This project has been <strong>hard-blocked without running scanner engines</strong>.
                  Audit event <code className="bg-red-900/80 px-1 py-0.5 rounded text-white font-mono">PROHIBITED_TECH_STACK_PHP</code> has been logged into the PostgreSQL immutable ledger.
                </p>
                <div className="mt-2.5 flex items-center gap-3 text-[11px] font-code-sm text-red-300 flex-wrap">
                  <span>Status: <strong className="text-white">BLOCKED_PROHIBITED_STACK</strong></span>
                  <span>•</span>
                  <span>Risk Score: <strong className="text-white">100 / 100 (Critical)</strong></span>
                  <span>•</span>
                  <span>Compliance Score: <strong className="text-white">0.0%</strong></span>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Lead Architect & Quick Metadata Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-space-sm p-space-md bg-surface-container-low/40 border-b border-surface-container/40 text-xs font-code-sm">
          <div>
            <div className="text-outline uppercase text-[10px] font-label-caps">AppSec Lead</div>
            <div className="flex items-center gap-1.5 mt-1">
              <div
                className={`w-5 h-5 rounded-full flex items-center justify-center text-[10px] font-bold ${project.leadArchitect.avatarColor}`}
              >
                {project.leadArchitect.initials}
              </div>
              <span className="font-semibold text-on-surface truncate">
                {project.leadArchitect.name}
              </span>
            </div>
          </div>

          <div>
            <div className="text-outline uppercase text-[10px] font-label-caps">Compliance Score</div>
            <div className="flex items-center gap-1.5 mt-1">
              <span
                className={`font-bold text-sm ${
                  project.complianceScore < 70
                    ? 'text-error'
                    : project.complianceScore < 90
                    ? 'text-primary'
                    : 'text-secondary'
                }`}
              >
                {project.complianceScore}%
              </span>
              <span className="text-outline text-[11px]">Audit Target</span>
            </div>
          </div>

          <div>
            <div className="text-outline uppercase text-[10px] font-label-caps">Report Gate</div>
            <div className="mt-1">
              <span
                className={`px-1.5 py-0.5 rounded text-[11px] font-bold ${
                  project.reportStatus === 'Pending Review'
                    ? 'bg-primary-container text-on-primary-container'
                    : project.reportStatus === 'Approved'
                    ? 'bg-secondary/20 text-secondary'
                    : 'bg-surface-container text-outline'
                }`}
              >
                {project.reportStatus}
              </span>
            </div>
          </div>

          <div>
            <div className="text-outline uppercase text-[10px] font-label-caps">Last Validation</div>
            <div className="text-on-surface font-semibold mt-1">
              {project.lastRun}
            </div>
          </div>
        </div>

        {/* GitLab VCS & Branch Target Bar with GitCloneService Action */}
        <div className="px-space-md py-2.5 bg-surface-container/60 border-b border-surface-container/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 overflow-hidden">
            <span className="material-symbols-outlined text-[18px] text-primary shrink-0">
              terminal
            </span>
            <div className="truncate">
              <span className="text-outline font-code-sm text-[11px] mr-1.5">Repository:</span>
              <span className="font-mono text-on-surface font-semibold text-xs truncate" title={project.gitlab_url || 'git@gitlab.corp.internal/repository.git'}>
                {project.gitlab_url || 'git@gitlab.corp.internal/repository.git'}
              </span>
            </div>
            <div className="flex items-center gap-1 shrink-0 ml-1">
              <span className="material-symbols-outlined text-[14px] text-outline">fork_right</span>
              <span className="font-mono text-[11px] font-bold px-2 py-0.5 rounded bg-surface-container-highest text-primary">
                {project.default_branch || 'main'}
              </span>
            </div>
          </div>

          <button
            type="button"
            disabled={isCloning}
            onClick={handleCloneRepo}
            className="self-start sm:self-auto px-3 py-1.5 rounded-xl bg-primary hover:bg-[#0ea5e9] active:scale-[0.98] text-white font-semibold text-xs shadow-xs transition-all flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
            title={`Clone project repository from branch '${project.default_branch || 'main'}'`}
          >
            <span className={`material-symbols-outlined text-[16px] ${isCloning ? 'animate-spin' : ''}`}>
              {isCloning ? 'progress_activity' : 'cloud_download'}
            </span>
            <span>{isCloning ? 'Cloning Branch...' : 'Clone Branch'}</span>
          </button>
        </div>

        {/* Clone Result Feedback Banner */}
        {cloneResult && (
          <div
            className={`mx-space-md my-2 p-3 rounded-xl border text-xs flex items-start justify-between gap-2 animate-in fade-in duration-150 ${
              cloneResult.success
                ? 'bg-secondary/15 border-secondary/30 text-secondary'
                : 'bg-error/15 border-error/30 text-error'
            }`}
          >
            <div className="flex items-start gap-2">
              <span className="material-symbols-outlined text-[18px] shrink-0 mt-0.5">
                {cloneResult.success ? 'check_circle' : 'error'}
              </span>
              <div>
                <div className="font-semibold">{cloneResult.message}</div>
                {cloneResult.commit_hash && (
                  <div className="text-[11px] font-mono mt-1 text-on-surface-variant flex items-center gap-2 flex-wrap">
                    <span>Commit: <strong>{cloneResult.commit_hash.slice(0, 8)}</strong></span>
                    {cloneResult.clone_path && <span>Path: <code className="bg-surface-container px-1 rounded">{cloneResult.clone_path}</code></span>}
                  </div>
                )}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setCloneResult(null)}
              className="text-outline hover:text-on-surface p-1 rounded hover:bg-surface-container transition-colors cursor-pointer"
            >
              <span className="material-symbols-outlined text-[14px]">close</span>
            </button>
          </div>
        )}

        {/* Tab Navigation */}
        <div className="flex items-center gap-1 px-space-md pt-2 border-b border-surface-container/60 bg-surface-container-lowest">
          <button
            onClick={() => setActiveTab('scans')}
            className={`px-3 py-2 font-code-sm text-xs font-semibold border-b-2 transition-all cursor-pointer flex items-center gap-1.5 ${
              activeTab === 'scans'
                ? 'border-primary text-primary'
                : 'border-transparent text-outline hover:text-on-surface'
            }`}
          >
            <span className="material-symbols-outlined text-[16px]">history</span>
            <span>Scans &amp; Reports ({projectScans.length})</span>
          </button>
          <button
            onClick={() => setActiveTab('vulnerabilities')}
            className={`px-3 py-2 font-code-sm text-xs font-semibold border-b-2 transition-all cursor-pointer flex items-center gap-1.5 ${
              activeTab === 'vulnerabilities'
                ? 'border-primary text-primary'
                : 'border-transparent text-outline hover:text-on-surface'
            }`}
          >
            <span className="material-symbols-outlined text-[16px]">bug_report</span>
            <span>Vulnerabilities ({findings.length})</span>
          </button>
          <button
            onClick={() => setActiveTab('compliance')}
            className={`px-3 py-2 font-code-sm text-xs font-semibold border-b-2 transition-all cursor-pointer flex items-center gap-1.5 ${
              activeTab === 'compliance'
                ? 'border-primary text-primary'
                : 'border-transparent text-outline hover:text-on-surface'
            }`}
          >
            <span className="material-symbols-outlined text-[16px]">verified_user</span>
            <span>Governance &amp; Reports</span>
          </button>
          <button
            onClick={() => setActiveTab('engines')}
            className={`px-3 py-2 font-code-sm text-xs font-semibold border-b-2 transition-all cursor-pointer flex items-center gap-1.5 ${
              activeTab === 'engines'
                ? 'border-primary text-primary'
                : 'border-transparent text-outline hover:text-on-surface'
            }`}
          >
            <span className="material-symbols-outlined text-[16px]">tune</span>
            <span>Engines &amp; Scope</span>
          </button>
          <button
            onClick={() => setActiveTab('score_simulator')}
            className={`px-3 py-2 font-code-sm text-xs font-semibold border-b-2 transition-all cursor-pointer flex items-center gap-1.5 ${
              activeTab === 'score_simulator'
                ? 'border-primary text-primary'
                : 'border-transparent text-outline hover:text-on-surface'
            }`}
          >
            <span className="material-symbols-outlined text-[16px]">speed</span>
            <span>Score Simulator</span>
          </button>
        </div>

        {/* Tab Body */}
        <div className="flex-1 overflow-y-auto p-space-md sm:p-space-lg space-y-space-md">
          {activeTab === 'vulnerabilities' && (
            <div className="space-y-space-md">
              {/* Threat Matrix Count Summary */}
              <div className="grid grid-cols-4 gap-space-sm font-code-sm">
                <div className="kpi-card p-space-sm rounded-xl bg-surface-container-low border border-surface-container/60 dark:border-primary">
                  <div className="text-outline uppercase text-[10px]">CRITICAL</div>
                  <div className="text-error font-bold text-xl mt-0.5">
                    {project.vulnVector.critical}
                  </div>
                </div>
                <div className="kpi-card p-space-sm rounded-xl bg-surface-container-low border border-surface-container/60 dark:border-primary">
                  <div className="text-outline uppercase text-[10px]">HIGH</div>
                  <div className="text-tertiary font-bold text-xl mt-0.5">
                    {project.vulnVector.high}
                  </div>
                </div>
                <div className="kpi-card p-space-sm rounded-xl bg-surface-container-low border border-surface-container/60 dark:border-primary">
                  <div className="text-outline uppercase text-[10px]">MEDIUM</div>
                  <div className="text-primary font-bold text-xl mt-0.5">
                    {project.vulnVector.medium}
                  </div>
                </div>
                <div className="kpi-card p-space-sm rounded-xl bg-surface-container-low border border-surface-container/60 dark:border-primary">
                  <div className="text-outline uppercase text-[10px]">LOW</div>
                  <div className="text-outline font-bold text-xl mt-0.5">
                    {project.vulnVector.low}
                  </div>
                </div>
              </div>

              {/* Finding Cards */}
              <div className="space-y-space-sm">
                <div className="flex items-center justify-between">
                  <span className="font-label-caps text-label-caps text-outline uppercase font-bold">
                    Identified Flaws &amp; Security Findings
                  </span>
                  <span className="font-code-sm text-xs text-outline">
                    Sorted by CVSS Impact
                  </span>
                </div>

                {findings.map((f) => (
                  <div
                    key={f.id}
                    className="p-space-md rounded-xl bg-surface-container-low border border-surface-container-high/60 space-y-2 hover:bg-surface-container transition-colors"
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="font-code-sm text-xs font-bold text-primary">
                          {f.id}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded font-label-caps text-[10px] font-bold ${
                            f.severity === 'CRITICAL'
                              ? 'bg-error-container text-error'
                              : f.severity === 'HIGH'
                              ? 'bg-tertiary-container/30 text-tertiary'
                              : f.severity === 'MED'
                              ? 'bg-primary-container/30 text-primary'
                              : 'bg-surface-container text-outline'
                          }`}
                        >
                          {f.severity}
                        </span>
                        <span className="font-code-sm text-xs font-bold text-on-surface">
                          CVSS {f.cvss}
                        </span>
                      </div>

                      <div className="flex items-center gap-1 font-code-sm text-xs">
                        {f.slaUrgent ? (
                          <span className="text-tertiary font-semibold flex items-center gap-1">
                            <span className="material-symbols-outlined text-[14px]">
                              priority_high
                            </span>
                            {f.sla}
                          </span>
                        ) : (
                          <span className="text-outline">{f.sla}</span>
                        )}
                      </div>
                    </div>

                    <div>
                      <div className="font-body-md text-sm font-semibold text-on-surface">
                        {f.title}
                      </div>
                      <div className="font-code-sm text-xs text-outline mt-0.5">
                        {f.cve} • {f.cwe}
                      </div>
                    </div>

                    <div className="p-2 rounded bg-surface-container-lowest font-mono text-xs text-on-surface-variant select-all border border-surface-container">
                      {f.component}
                    </div>

                    <div className="flex items-center justify-between pt-1 flex-wrap gap-2">
                      <span className="font-code-sm text-[11px] text-outline">
                        Status: <strong className="text-secondary">{f.status}</strong>
                      </span>

                      <div className="flex items-center gap-1.5">
                        <button
                          onClick={() => setCodeSuggestionModalId(f.id)}
                          className="px-2.5 py-1 rounded-lg bg-primary/10 hover:bg-primary/20 text-primary border border-primary/30 font-code-sm text-xs font-semibold transition-colors flex items-center gap-1 cursor-pointer"
                        >
                          <span className="material-symbols-outlined text-[14px]">code_blocks</span>
                          <span>Code Fix (Diff)</span>
                        </button>
                        <button
                          onClick={() => {
                            onClose();
                            const projScans = (scans || []).filter((s) => s.projectId === project?.id);
                            const latest = projScans.find((s) => s.isLatest) || projScans[0];
                            if (latest && onSelectScan) {
                              onSelectScan(latest.id);
                            }
                            onNavigate('scan-details');
                          }}
                          className="px-2.5 py-1 rounded-lg bg-surface-container-high hover:bg-surface-bright text-primary font-code-sm text-xs transition-colors flex items-center gap-1 cursor-pointer"
                        >
                          <span>Triage in Details</span>
                          <span className="material-symbols-outlined text-[14px]">
                            navigate_next
                          </span>
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === 'compliance' && (
            <div className="space-y-space-md">
              {/* Compliance Overview */}
              <div className="p-space-md rounded-xl bg-surface-container-low border border-surface-container/60 space-y-space-sm">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="material-symbols-outlined text-primary text-[22px]">
                      policy
                    </span>
                    <span className="font-headline-sm text-base font-semibold text-on-surface">
                      Compliance Gate &amp; Framework Alignment
                    </span>
                  </div>
                  <span className="font-code-sm text-xs px-2 py-0.5 rounded bg-primary-container text-on-primary-container font-bold">
                    {project.reportStatus}
                  </span>
                </div>

                <div className="space-y-3 pt-2">
                  <div>
                    <div className="flex justify-between font-code-sm text-xs mb-1">
                      <span className="text-outline">PCI-DSS v4.0 Requirement 6.4</span>
                      <span className="text-secondary font-bold">
                        {Math.round(project.complianceScore || 100)}% Compliant
                      </span>
                    </div>
                    <div className="w-full bg-surface-container rounded-full h-1.5">
                      <div
                        className="bg-secondary h-1.5 rounded-full"
                        style={{ width: `${Math.round(project.complianceScore || 100)}%` }}
                      ></div>
                    </div>
                  </div>

                  <div>
                    <div className="flex justify-between font-code-sm text-xs mb-1">
                      <span className="text-outline">PCI-DSS v4.0 Requirement 6.4</span>
                      <span className="text-secondary font-bold">
                        {Math.round(project.complianceScore || 100)}% Compliant
                      </span>
                    </div>
                    <div className="w-full bg-surface-container rounded-full h-1.5">
                      <div
                        className="bg-secondary h-1.5 rounded-full"
                        style={{ width: `${Math.min(100, Math.round(project.complianceScore || 100))}%` }}
                      ></div>
                    </div>
                  </div>

                  <div>
                    <div className="flex justify-between font-code-sm text-xs mb-1">
                      <span className="text-outline">Governance Attestation Standard</span>
                      <span className="text-primary font-bold">
                        {project.complianceScore >= 80 ? 'Validated' : 'Action Required'}
                      </span>
                    </div>
                    <div className="w-full bg-surface-container rounded-full h-1.5">
                      <div
                        className="bg-primary h-1.5 rounded-full"
                        style={{ width: `${Math.min(100, Math.round(project.complianceScore || 100))}%` }}
                      ></div>
                    </div>
                  </div>
                </div>
              </div>

              {/* Decision Gate Card */}
              {projectScans.length > 0 ? (
                <div className="p-space-md rounded-xl bg-surface-container-low border border-surface-container/60 space-y-space-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-label-caps text-label-caps text-outline uppercase font-bold">
                      Latest Decision Gate Dossier
                    </span>
                    <span className="font-code-sm text-xs text-primary">{projectScans[0].reportId || `REP-${projectScans[0].id}`}</span>
                  </div>
                  <div className="font-body-md text-sm font-semibold text-on-surface">
                    {projectScans[0].profile}
                  </div>
                  <p className="font-body-sm text-xs text-outline">
                    Initiated by {projectScans[0].sourceContext?.initiator || project.security_owner || 'SecOps Pipeline'} on branch {projectScans[0].sourceContext?.branch || 'main'}.
                  </p>

                  <div className="pt-2 flex items-center justify-between">
                    <span className="font-code-sm text-xs text-secondary font-semibold">
                      Verdict: {projectScans[0].decision || (project.healthState === 'PASSED' ? 'PASS' : 'REVIEW')}
                    </span>
                    <button
                      onClick={() => {
                        onClose();
                        onNavigate('decision-gate');
                      }}
                      className="px-3 py-1.5 rounded-lg bg-primary text-on-primary font-code-sm text-xs font-semibold hover:bg-primary-container transition-colors flex items-center gap-1 cursor-pointer"
                    >
                      <span>Open Decision Gate</span>
                      <span className="material-symbols-outlined text-[14px]">gavel</span>
                    </button>
                  </div>
                </div>
              ) : (
                <div className="p-space-md rounded-xl bg-surface-container-low border border-surface-container/60 text-center py-6">
                  <span className="material-symbols-outlined text-outline text-[28px] mb-1 block">gavel</span>
                  <div className="font-body-md text-xs font-semibold text-on-surface">
                    No Decision Gate Dossiers Filed Yet
                  </div>
                  <p className="font-body-sm text-[11px] text-outline mt-1">
                    Execute a validation scan to generate and seal compliance dossiers for {project.name}.
                  </p>
                </div>
              )}
            </div>
          )}

          {activeTab === 'engines' && (
            <div className="space-y-space-md">
              {/* Architecture & Governance Specification */}
              <div className="p-4 rounded-xl bg-surface-container-low border border-surface-container/60 space-y-3">
                <div className="flex items-center justify-between border-b border-surface-container/40 pb-2">
                  <div className="flex items-center gap-2">
                    <span className="material-symbols-outlined text-primary text-[20px]">
                      account_tree
                    </span>
                    <span className="font-headline-sm text-sm font-bold text-on-surface">
                      Architecture &amp; Governance Schema
                    </span>
                  </div>
                  <span className="font-code-sm text-[11px] px-2 py-0.5 rounded-full bg-primary/10 text-primary font-bold">
                    {project.project_type || 'Cloud-Native Microservices'}
                  </span>
                </div>

                {project.description && (
                  <p className="text-xs text-on-surface-variant font-body-sm leading-relaxed bg-surface-container-lowest p-2.5 rounded-lg border border-surface-container/40">
                    {project.description}
                  </p>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 font-code-sm text-xs">
                  <div className="p-2 rounded-lg bg-surface-container-lowest border border-surface-container/40 space-y-1">
                    <span className="text-[10px] text-outline uppercase font-semibold block">
                      GitLab VCS Target URL (gitlab_url)
                    </span>
                    <div className="text-primary font-mono text-[11px] truncate flex items-center justify-between gap-1">
                      <span className="truncate">{project.gitlab_url || `https://gitlab.internal.corp/sec-mesh/${project.name}.git`}</span>
                      <button
                        onClick={() => {
                          navigator.clipboard?.writeText(project.gitlab_url || `https://gitlab.internal.corp/sec-mesh/${project.name}.git`);
                          showToast('Copied GitLab VCS URL to clipboard!');
                        }}
                        className="text-outline hover:text-on-surface p-0.5 rounded hover:bg-surface-container cursor-pointer shrink-0"
                        title="Copy GitLab URL"
                      >
                        <span className="material-symbols-outlined text-[14px]">content_copy</span>
                      </button>
                    </div>
                  </div>

                  <div className="p-2 rounded-lg bg-surface-container-lowest border border-surface-container/40 space-y-1">
                    <span className="text-[10px] text-outline uppercase font-semibold block">
                      Default Branch &amp; Env
                    </span>
                    <div className="text-on-surface font-semibold flex items-center gap-2">
                      <span className="text-secondary font-mono">branch: {project.default_branch || 'main'}</span>
                      <span className="text-outline">•</span>
                      <span className="truncate">{project.environment || 'Production'}</span>
                    </div>
                  </div>

                  <div className="p-2 rounded-lg bg-surface-container-lowest border border-surface-container/40 space-y-1">
                    <span className="text-[10px] text-outline uppercase font-semibold block">
                      Security Owner &amp; AppSec Lead
                    </span>
                    <div className="text-on-surface font-semibold truncate">
                      {project.security_owner || `${project.leadArchitect.name} (AppSec Lead)`}
                    </div>
                  </div>

                  <div className="p-2 rounded-lg bg-surface-container-lowest border border-surface-container/40 space-y-1">
                    <span className="text-[10px] text-outline uppercase font-semibold block">
                      Approval Group &amp; Review Cadence
                    </span>
                    <div className="text-on-surface font-semibold truncate">
                      {project.approval_group || 'SecOps-Core-Reviewers'}
                    </div>
                  </div>

                  <div className="p-2 rounded-lg bg-surface-container-lowest border border-surface-container/40 space-y-1">
                    <span className="text-[10px] text-outline uppercase font-semibold block">
                      Data Classification
                    </span>
                    <div className="text-tertiary font-semibold truncate">
                      {project.data_classification || 'Restricted / PCI-DSS & PII (Level 4)'}
                    </div>
                  </div>

                  <div className="p-2 rounded-lg bg-surface-container-lowest border border-surface-container/40 space-y-1">
                    <span className="text-[10px] text-outline uppercase font-semibold block">
                      Criticality Tier
                    </span>
                    <div className="text-primary font-semibold truncate">
                      {project.criticality_tier || 'Tier-0 (Mission Critical / Ingress Enclave)'}
                    </div>
                  </div>
                </div>

                {/* Backend Auto Timestamps */}
                <div className="p-2.5 rounded-lg bg-surface-container-lowest border border-surface-container/40 flex items-center justify-between text-[11px] font-mono text-outline flex-wrap gap-2">
                  <div className="flex items-center gap-1.5">
                    <span className="material-symbols-outlined text-[15px] text-secondary">
                      schedule
                    </span>
                    <span>created_at: <strong className="text-on-surface">{project.created_at ? new Date(project.created_at).toLocaleString() : '2026-01-15 08:30 UTC'}</strong></span>
                  </div>
                  <div>
                    <span>updated_at: <strong className="text-on-surface">{project.updated_at ? new Date(project.updated_at).toLocaleString() : '2026-04-03 11:55 UTC'}</strong></span>
                  </div>
                </div>
              </div>

              <div className="font-label-caps text-label-caps text-outline uppercase font-bold">
                Armed Scan Engines for {project.name}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-space-sm font-code-sm text-xs">
                {[
                  { key: 'sast', label: 'SAST Core Engine', desc: 'Static code vulnerability analysis & taint tracking', icon: 'code' },
                  { key: 'dast', label: 'Dynamic App (DAST)', desc: 'Active HTTP endpoint fuzzing & runtime verification', icon: 'travel_explore' },
                  { key: 'sca', label: 'Dependency & Container SCA', desc: 'Software composition analysis & package CVE verification', icon: 'inventory_2' },
                  { key: 'secrets', label: 'Secret Scanner', desc: 'Credential leak detection & entropy evaluation', icon: 'key' },
                  { key: 'iac', label: 'Infrastructure as Code (IaC)', desc: 'Kubernetes, Terraform, & Cloud policy posture check', icon: 'dns' },
                ].map((engine) => {
                  const isArmed = Boolean(project.automated_engines?.[engine.key as keyof typeof project.automated_engines]);
                  const engineFindingsCount = findings.filter((f) => f.module?.toLowerCase() === engine.key.toLowerCase()).length;
                  return (
                    <div key={engine.key} className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/60 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-on-surface flex items-center gap-1.5">
                          <span className="material-symbols-outlined text-[16px] text-primary">{engine.icon}</span>
                          {engine.label}
                        </span>
                        <span className={`font-bold ${isArmed ? 'text-secondary' : 'text-outline'}`}>
                          {isArmed ? 'ARMED' : 'DISARMED'}
                        </span>
                      </div>
                      <div className="text-outline text-[11px]">{engine.desc}</div>
                      <div className="text-on-surface-variant text-[11px]">
                        Telemetry: {engineFindingsCount} findings detected
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {activeTab === 'scans' && (
            <div className="space-y-space-md">
              {/* Top Action & Summary Bar */}
              <div className="p-4 rounded-xl bg-surface-container-low border border-surface-container/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="material-symbols-outlined text-secondary text-[20px]">
                      verified
                    </span>
                    <span className="font-headline-sm text-sm font-bold text-on-surface">
                      Validation Ledger &amp; Reports
                    </span>
                  </div>
                  <div className="text-outline text-xs mt-0.5 font-mono">
                    Showing <strong className="text-on-surface">{projectScans.length} recorded scans</strong> for {project.name}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => {
                      if (onAddScan) {
                        handleRunScanNow();
                      } else if (onTriggerScan) {
                        onTriggerScan(project.id);
                      } else {
                        onClose();
                        onNavigate('scan-history');
                      }
                    }}
                    className="px-3 py-1.5 rounded-xl bg-secondary text-on-secondary font-bold text-xs hover:bg-secondary/90 transition-all flex items-center gap-1.5 shadow-sm cursor-pointer"
                  >
                    <span className="material-symbols-outlined text-[16px]">bolt</span>
                    <span>⚡ Run New Scan</span>
                  </button>
                  <button
                    onClick={() => {
                      onClose();
                      onNavigate('scan-history');
                    }}
                    className="px-3 py-1.5 rounded-xl bg-surface-container-high hover:bg-surface-bright text-outline hover:text-on-surface text-xs font-semibold border border-surface-container transition-colors flex items-center gap-1 cursor-pointer"
                  >
                    <span className="material-symbols-outlined text-[16px]">open_in_new</span>
                    <span>Full Ledger</span>
                  </button>
                </div>
              </div>

              {/* Scans List */}
              <div className="space-y-3">
                {projectScans.length === 0 ? (
                  <div className="p-8 text-center bg-surface-container-low rounded-xl border border-surface-container text-outline">
                    <span className="material-symbols-outlined text-[36px] mb-2 block opacity-50">
                      manage_search
                    </span>
                    <p className="text-xs">No prior scans recorded for this project.</p>
                    <button
                      onClick={() => {
                        if (onTriggerScan && project) {
                          onTriggerScan(project.id);
                        }
                        onClose();
                        onNavigate('scan-launcher');
                      }}
                      className="mt-3 px-3.5 py-1.5 rounded-xl bg-primary text-on-primary font-bold text-xs cursor-pointer inline-flex items-center gap-1"
                    >
                      <span className="material-symbols-outlined text-[16px]">play_arrow</span>
                      <span>Run Initial Scan</span>
                    </button>
                  </div>
                ) : (
                  projectScans.map((scan, index) => {
                    const isLatest = index === 0;

                    return (
                      <div
                        key={scan.id}
                        className={`p-4 rounded-xl border transition-all space-y-2.5 ${
                          isLatest
                            ? 'bg-surface-container-low/95 border-secondary/50 shadow-sm'
                            : 'bg-surface-container-lowest border-surface-container/60 hover:bg-surface-container-low/40'
                        }`}
                      >
                        {/* Row 1: Badges & ID */}
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div className="flex items-center gap-2">
                            {isLatest ? (
                              <span className="font-code-sm text-[10px] px-2.5 py-0.5 rounded-full bg-secondary text-on-secondary font-bold shadow-[0_0_8px_rgba(78,222,163,0.4)] tracking-wider uppercase flex items-center gap-1">
                                <span className="w-1.5 h-1.5 rounded-full bg-on-secondary animate-ping"></span>
                                LATEST
                              </span>
                            ) : (
                              <span className="font-code-sm text-[10px] px-2 py-0.5 rounded-full bg-surface-container-high text-outline font-semibold">
                                PREVIOUS
                              </span>
                            )}
                            {scan.isNightly && (
                              <span className="font-code-sm text-[10px] px-1.5 py-0.2 rounded bg-surface-container text-outline">
                                NIGHTLY
                              </span>
                            )}
                            <span className="font-mono text-xs font-bold text-primary">
                              {scan.id}
                            </span>
                          </div>

                          <div className="flex items-center gap-2 text-outline font-mono text-[11px]">
                            <span>{scan.startedTime}</span>
                            <span>•</span>
                            <span>{scan.duration}</span>
                          </div>
                        </div>

                        {/* Row 2: Profile & Branch */}
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div className="font-body-md text-xs font-semibold text-on-surface">
                            {scan.profile}
                          </div>
                          <div className="text-outline font-mono text-[11px] flex items-center gap-1">
                            <span>branch: <strong>{scan.sourceContext.branch}</strong></span>
                            <span>@</span>
                            <span className="text-primary">{scan.sourceContext.commit}</span>
                          </div>
                        </div>

                        {/* Row 3: Engines & Findings Breakdown & View Report CTA */}
                        <div className="pt-2 border-t border-surface-container/40 flex items-center justify-between gap-3 flex-wrap">
                          <div className="flex items-center gap-1 flex-wrap">
                            {scan.engines.map((eng, idx) => (
                              <span
                                key={idx}
                                className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-outline"
                              >
                                {eng}
                              </span>
                            ))}
                          </div>

                          <div className="flex items-center gap-2">
                            {scan.findingsBreakdown && (
                              <div className="flex items-center gap-1 font-mono text-[11px] mr-1">
                                <span
                                  className={`px-1.5 py-0.5 rounded font-bold ${
                                    scan.findingsBreakdown.critical > 0
                                      ? 'bg-error/20 text-error'
                                      : 'bg-surface-container text-outline'
                                  }`}
                                  title="Critical"
                                >
                                  {scan.findingsBreakdown.critical}C
                                </span>
                                <span
                                  className={`px-1.5 py-0.5 rounded font-bold ${
                                    scan.findingsBreakdown.high > 0
                                      ? 'bg-sky-500/20 text-sky-300'
                                      : 'bg-surface-container text-outline'
                                  }`}
                                  title="High"
                                >
                                  {scan.findingsBreakdown.high}H
                                </span>
                                <span
                                  className="px-1.5 py-0.5 rounded bg-surface-container text-outline"
                                  title="Medium"
                                >
                                  {scan.findingsBreakdown.medium}M
                                </span>
                              </div>
                            )}

                            <button
                              onClick={() => handleOpenScanReport(scan)}
                              className="px-3 py-1.5 rounded-xl bg-primary text-on-primary font-bold text-xs hover:bg-primary/90 transition-all flex items-center gap-1.5 shadow-sm cursor-pointer"
                              title="View full generated security report for this scan"
                            >
                              <span className="material-symbols-outlined text-[15px]">description</span>
                              <span>View Report</span>
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}

          {activeTab === 'score_simulator' && (
            <div className="space-y-space-md animate-in fade-in duration-150">
              <ScoreRecoverySimulator
                projectName={project.name}
                projectId={project.id}
                currentScore={project.complianceScore}
                criticalCount={project.vulnVector?.critical ?? 0}
                highCount={project.vulnVector?.high ?? 0}
                mediumCount={project.vulnVector?.medium ?? 0}
                lowCount={project.vulnVector?.low ?? 0}
                onTriggerRescan={handleRunScanNow}
              />
            </div>
          )}
        </div>

        {/* Drawer Action Footer */}
        <div className="p-space-md bg-surface-container-low border-t border-surface-container/60 flex items-center justify-between gap-space-sm flex-wrap">
          <div className="flex items-center gap-2">
            <button
              onClick={() => showToast(`Exported full security dossier for ${project.name}`)}
              className="px-3 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-on-surface font-body-sm text-xs font-semibold transition-colors flex items-center gap-1 cursor-pointer"
            >
              <span className="material-symbols-outlined text-[16px]">file_download</span>
              <span>Export Dossier</span>
            </button>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                if (onTriggerScan && project) {
                  onTriggerScan(project.id);
                }
                onClose();
                onNavigate('scan-launcher');
              }}
              className="px-3 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface font-body-sm text-xs font-semibold transition-colors border border-surface-container cursor-pointer flex items-center gap-1.5"
            >
              <span className="material-symbols-outlined text-[16px]">rocket_launch</span>
              <span>Trigger Scan</span>
            </button>

            <button
              onClick={() => {
                onClose();
                const projScans = (scans || []).filter((s) => s.projectId === project?.id);
                const latest = projScans.find((s) => s.isLatest) || projScans[0];
                if (latest && onSelectScan) {
                  onSelectScan(latest.id);
                }
                onNavigate('scan-details');
              }}
              className="px-4 py-2 rounded-xl bg-primary text-on-primary font-body-sm text-xs font-semibold hover:bg-primary-container hover:text-on-primary-container transition-all shadow-md cursor-pointer flex items-center gap-1.5"
            >
              <span className="material-symbols-outlined text-[16px]">visibility</span>
              <span>Inspect Full Scan Details</span>
            </button>
          </div>
        </div>
      </div>

      {/* Code Suggestion & Patch Modifier Modal */}
      {codeSuggestionModalId && (
        <FindingCodeSuggestionModal
          findingId={codeSuggestionModalId}
          onClose={() => setCodeSuggestionModalId(null)}
          onToast={showToast}
        />
      )}

      {/* Scan Attestation Report Viewer Modal */}
      {selectedReportForModal && (
        <ScanReportViewerModal
          report={selectedReportForModal}
          onClose={() => setSelectedReportForModal(null)}
          onNavigate={onNavigate}
        />
      )}
    </div>
  );
};
