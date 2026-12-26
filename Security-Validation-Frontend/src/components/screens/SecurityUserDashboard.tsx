import React, { useState, useEffect, useMemo } from 'react';
import { ScreenId, MonitoredProject, UserRole, ScanRecord, SecurityReport, Finding, SystemAuditEvent } from '../../types';
import { ProjectDetailsDrawer } from '../ProjectDetailsDrawer';
import { FindingCodeSuggestionModal } from '../common/FindingCodeSuggestionModal';
import { projectService } from '../../services/projectService';
import { scanService } from '../../services/scanService';
import { auditService } from '../../services/auditService';
import { reportEvaluationService, EvaluationRecord } from '../../services/reportEvaluationService';
import { ReportLiveStatusModal } from '../common/ReportLiveStatusModal';

interface SecurityUserDashboardProps {
  onNavigate: (screen: ScreenId) => void;
  projects?: MonitoredProject[];
  onOpenAddProject?: () => void;
  userRole?: UserRole;
  scans?: ScanRecord[];
  reports?: SecurityReport[];
  findings?: Finding[];
  onSelectProjectForScanHistory?: (projectId: string) => void;
  onTriggerScan?: (projectId: string) => void;
  onAddScan?: (newScan: ScanRecord, newReport?: SecurityReport) => void;
  onSelectScan?: (scanId: string) => void;
}

export const SecurityUserDashboard: React.FC<SecurityUserDashboardProps> = ({
  onNavigate,
  projects = [],
  onOpenAddProject,
  userRole,
  scans = [],
  reports = [],
  findings = [],
  onSelectProjectForScanHistory,
  onTriggerScan,
  onAddScan,
  onSelectScan,
}) => {
  const [internalProjects, setInternalProjects] = useState<MonitoredProject[]>([]);
  const [internalFindings, setInternalFindings] = useState<Finding[]>([]);
  const [internalScans, setInternalScans] = useState<ScanRecord[]>([]);
  const [auditEvents, setAuditEvents] = useState<SystemAuditEvent[]>([]);
  const [telemetryTab, setTelemetryTab] = useState<'pipeline' | 'audit'>('pipeline');
  const [isStreamCleared, setIsStreamCleared] = useState(false);

  useEffect(() => {
    if (!projects || projects.length === 0) {
      projectService.listProjects().then((data) => {
        if (data && Array.isArray(data)) setInternalProjects(data);
      }).catch(console.warn);
    }
    if (!findings || findings.length === 0) {
      scanService.getFindings().then((data) => {
        if (data && Array.isArray(data)) setInternalFindings(data);
      }).catch(console.warn);
    }
    if (!scans || scans.length === 0) {
      scanService.getScans().then((data) => {
        if (data && Array.isArray(data)) setInternalScans(data);
      }).catch(console.warn);
    }
    auditService.getAuditEvents().then((data) => {
      if (data && Array.isArray(data)) setAuditEvents(data);
    }).catch(console.warn);
  }, [projects, findings, scans]);

  const allProjects = projects !== undefined && projects.length > 0 ? projects : internalProjects;
  const activeFindings = findings !== undefined && findings.length > 0 ? findings : internalFindings;
  const allScans = scans !== undefined && scans.length > 0 ? scans : internalScans;
  const activeRunningScan = allScans.find((s) => s.status === 'Running');
  const latestScan = activeRunningScan || allScans[0] || null;

  const scanTelemetryLogs: string[] = useMemo(() => {
    if (!latestScan) return [];
    const rLogs = latestScan.finalReport?.logs || (latestScan as any).logs;
    if (Array.isArray(rLogs) && rLogs.length > 0) {
      return rLogs.map((item) =>
        typeof item === 'string' ? item : `[${item.time || 'UTC'}] [${item.level || 'INFO'}] ${item.text || ''}`
      );
    }
    return [];
  }, [latestScan]);
  const [activeTab, setActiveTab] = useState<'assigned' | 'triage' | 'drafts'>('assigned');
  const [resolvedIds, setResolvedIds] = useState<string[]>([]);
  const [selectedProject, setSelectedProject] = useState<MonitoredProject | null>(allProjects[0] || null);
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);
  const [codeSuggestionModalId, setCodeSuggestionModalId] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  // Live Report Evaluation State
  const [evaluations, setEvaluations] = useState<Record<string, EvaluationRecord>>(() =>
    reportEvaluationService.getAllEvaluations()
  );
  const [activeModalReport, setActiveModalReport] = useState<SecurityReport | null>(null);

  useEffect(() => {
    const unsub = reportEvaluationService.subscribe((records) => {
      setEvaluations(records);
    });
    return () => unsub();
  }, []);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3800);
  };

  const handleSendReportForEvaluation = async (report: SecurityReport, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    try {
      const updated = await reportEvaluationService.sendForEvaluation(
        { id: report.id, title: report.title, projectId: report.projectId, projectName: report.projectName },
        { name: 'Sunil Saini', role: userRole || 'security-user' }
      );
      setEvaluations((prev) => ({ ...prev, [report.id]: updated }));
      showToast(`Attestation Report ${report.id} dispatched to SecOps Admin. Push notification sent.`);
      setActiveModalReport(report);
    } catch (err) {
      console.error('[Evaluation Dispatch Error]', err);
    }
  };

  const handleInspectProject = (proj: MonitoredProject) => {
    setSelectedProject(proj);
    setIsDrawerOpen(true);
  };

  const handleVerifyFix = (id: string) => {
    setResolvedIds([...resolvedIds, id]);
    showToast(`Remediation verified for ${id.toUpperCase()}`);
  };

  return (
    <div className="flex flex-col w-full text-on-surface pb-16">
      {/* Sub-header Breadcrumb */}
      <div className="w-full px-space-md lg:px-space-lg py-space-sm flex items-center justify-between bg-surface-container-lowest border-b border-surface-container/40">
        <div className="flex items-center gap-space-xs text-outline font-body-sm text-body-sm">
          <button
            onClick={() => onNavigate('security-admin')}
            className="hover:text-on-surface transition-colors flex items-center gap-1 cursor-pointer"
          >
            <span className="material-symbols-outlined text-[16px]">home</span>
            <span>Console</span>
          </button>
          <span className="text-outline-variant">/</span>
          <span className="text-outline">Operator</span>
          <span className="text-outline-variant">/</span>
          <span className="text-on-surface font-medium">SecOps Node 04</span>
        </div>
        <div className="flex items-center gap-space-md">
          <span className="font-code-sm text-code-sm text-secondary flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-secondary animate-pulse"></span>
            Telemetry Synced
          </span>
          <span className="font-code-sm text-code-sm text-outline hidden sm:inline">
            5 Active Targets
          </span>
        </div>
      </div>

      <div className="w-full px-space-md lg:px-space-lg py-space-md">
        {/* Workspace Context Header Banner */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md mb-space-lg">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="font-label-caps text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-outline uppercase font-bold">
                WORKSPACE CONTEXT
              </span>
              <span className="font-code-sm text-xs text-outline">
                AppSec Operations Node 04
              </span>
              <span className="text-outline">•</span>
              <span className="font-code-sm text-xs text-secondary flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-secondary"></span>
                Telemetry Synced
              </span>
            </div>
            <h1 className="font-headline-lg text-headline-lg font-bold text-on-surface">
              Operational Security Engineer View
            </h1>
            <div className="font-code-sm text-xs text-outline mt-1">
              Assigned Repositories: <strong className="text-on-surface">5 Active Targets</strong>
            </div>
          </div>

          <div className="flex flex-col items-center lg:items-end gap-3 shrink-0">
            {/* Row 1: Segmented Pill Capsule for Filter Tabs */}
            <div className="inline-flex items-center gap-1 bg-surface-container-lowest p-1.5 rounded-2xl border border-surface-container-high shadow-inner">
              <button
                onClick={() => setActiveTab('assigned')}
                className={`px-4 py-1.5 rounded-xl font-mono text-xs font-semibold transition-all cursor-pointer ${
                  activeTab === 'assigned'
                    ? 'bg-surface-container-high text-primary shadow-sm'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Assigned Projects (5)
              </button>
              <button
                onClick={() => setActiveTab('triage')}
                className={`px-3.5 py-1.5 rounded-xl font-mono text-xs transition-all cursor-pointer ${
                  activeTab === 'triage'
                    ? 'bg-surface-container-high text-primary shadow-sm font-semibold'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Pending Triage (14)
              </button>
              <button
                onClick={() => setActiveTab('drafts')}
                className={`px-3.5 py-1.5 rounded-xl font-mono text-xs transition-all cursor-pointer ${
                  activeTab === 'drafts'
                    ? 'bg-surface-container-high text-primary shadow-sm font-semibold'
                    : 'text-outline hover:text-on-surface'
                }`}
              >
                Drafts (2)
              </button>
            </div>

            {/* Row 2: Distinct High-Contrast Action Buttons Group */}
            <div className="flex items-center gap-3 flex-wrap">
              <button
                onClick={onOpenAddProject}
                className="px-4 py-2.5 rounded-2xl bg-[#064e3b]/25 hover:bg-[#064e3b]/40 text-[#34d399] border border-[#059669]/60 hover:border-[#10b981] font-mono text-xs font-semibold transition-all shadow-xs cursor-pointer flex items-center gap-2 group"
                type="button"
                title="Onboard New Target Project"
              >
                <span className="material-symbols-outlined text-[19px] text-[#34d399] group-hover:scale-105 transition-transform">
                  create_new_folder
                </span>
                <span>+ Add Project</span>
              </button>

              <button
                onClick={() => {
                  const targetReport = reports[0];
                  if (targetReport) {
                    const evalRec = evaluations[targetReport.id] || reportEvaluationService.getEvaluation(targetReport.id);
                    if (evalRec.stage === 'SCAN_VERIFIED') {
                      handleSendReportForEvaluation(targetReport);
                    } else {
                      setActiveModalReport(targetReport);
                    }
                  } else {
                    onNavigate('decision-gate');
                  }
                }}
                className="px-4 py-2.5 rounded-2xl bg-surface-container-high hover:bg-surface-bright text-on-surface border border-surface-container-highest font-sans text-xs font-bold transition-all shadow-sm cursor-pointer flex items-center gap-2 group"
                type="button"
                title="Submit Attestation Report for Gate Evaluation"
              >
                <span className="material-symbols-outlined text-[20px] text-primary group-hover:scale-105 transition-transform">
                  assignment_turned_in
                </span>
                <span>Submit Report for Gate Signoff</span>
              </button>

              <button
                onClick={() => onNavigate('scan-launcher')}
                className="px-4 py-2.5 rounded-2xl bg-[#7dd3fc] hover:bg-[#93c5fd] text-[#0f172a] font-sans text-xs font-bold transition-all shadow-md shadow-sky-500/20 active:scale-[0.98] cursor-pointer flex items-center gap-2 group"
                type="button"
                title="Launch New Validation Scan"
              >
                <span className="material-symbols-outlined text-[20px] text-[#0f172a] group-hover:-translate-y-0.5 group-hover:translate-x-0.5 transition-transform">
                  rocket_launch
                </span>
                <span>Launch New Validation</span>
              </button>
            </div>
          </div>
        </div>

        {/* 4 Posture Metric Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-space-md mb-space-lg">
          {/* Card 1: Assigned Active Projects */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl border border-surface-container/50 dark:border-primary flex flex-col justify-between shadow-sm">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                ASSIGNED ACTIVE PROJECTS
              </span>
              <span className="material-symbols-outlined text-outline text-[18px]">
                folder_special
              </span>
            </div>
            <div className="my-2 flex items-baseline justify-between">
              <div className="font-headline-xl text-3xl font-bold text-on-surface">{allProjects.length}</div>
              <span className="font-code-sm text-xs text-secondary flex items-center gap-1">
                <span className="material-symbols-outlined text-[14px]">verified</span>
                {allProjects.filter((p) => p.healthState === 'PASSED' || (p.complianceScore && p.complianceScore >= 90)).length} Compliant
              </span>
            </div>
            <div className="flex items-center justify-between text-code-sm text-xs text-outline border-t border-surface-container/40 pt-1.5">
              <span>Validation in Progress</span>
              <span className="text-primary font-bold">
                {allProjects.filter((p) => p.healthState === 'CRITICAL' || p.healthState === 'DEGRADED').length} Under Scope
              </span>
            </div>
          </div>

          {/* Card 2: In-Flight Scans */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl border border-surface-container/50 dark:border-primary flex flex-col justify-between shadow-sm">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                IN-FLIGHT SCANS
              </span>
              <span className="w-2 h-2 rounded-full bg-primary animate-ping"></span>
            </div>
            <div className="my-2 flex items-baseline justify-between">
              <div className="flex items-baseline gap-1.5">
                <span className="font-headline-xl text-3xl font-bold text-primary">
                  {scans.filter((s) => s.status === 'Running' || (s.status as any) === 'Under Review').length}
                </span>
                <span className="font-code-sm text-xs text-outline">active jobs</span>
              </div>
              <span className="font-code-sm text-[10px] px-1.5 py-0.5 rounded bg-surface-container text-outline">
                LATEST: {scans[0]?.id || 'N/A'}
              </span>
            </div>
            <div className="flex items-center justify-between text-code-sm text-xs text-outline border-t border-surface-container/40 pt-1.5">
              <span className="flex items-center gap-1">
                <span className="material-symbols-outlined text-[14px] text-primary">sync</span>
                {allProjects[0]?.name || 'Target Scope'}
              </span>
              <span className="text-secondary font-bold">
                {scans[0]?.pciScore || '100% Validated'}
              </span>
            </div>
          </div>

          {/* Card 3: Open Findings to Triage */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl border border-surface-container/50 dark:border-primary flex flex-col justify-between shadow-sm">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                OPEN FINDINGS TO TRIAGE
              </span>
              <span className="material-symbols-outlined text-tertiary text-[18px]">
                warning
              </span>
            </div>
            <div className="my-2 flex items-baseline justify-between">
              <div className="font-headline-xl text-3xl font-bold text-on-surface">
                {activeFindings.length}
              </div>
              <span className="font-code-sm text-xs px-1.5 py-0.5 rounded bg-tertiary-container text-on-tertiary-container font-bold">
                {activeFindings.filter((f) => f.severity === 'CRITICAL').length} CRITICAL
              </span>
            </div>
            <div className="grid grid-cols-3 gap-1 font-code-sm text-xs text-center border-t border-surface-container/40 pt-1.5">
              <span className="text-tertiary font-bold">
                {activeFindings.filter((f) => f.severity === 'CRITICAL').length} CRIT
              </span>
              <span className="text-tertiary-fixed-dim font-bold">
                {activeFindings.filter((f) => f.severity === 'HIGH').length} HIGH
              </span>
              <span className="text-primary font-bold">
                {activeFindings.filter((f) => (f.severity as string) === 'MEDIUM' || f.severity === 'MED').length} MED
              </span>
            </div>
          </div>

          {/* Card 4: Gate Approvals & Signoffs */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl border border-surface-container/50 dark:border-primary flex flex-col justify-between shadow-sm">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                GATE APPROVALS &amp; SIGNOFFS
              </span>
              <span className="material-symbols-outlined text-outline text-[18px]">
                sync_alt
              </span>
            </div>
            <div className="my-2 flex items-baseline justify-between">
              <div className="flex items-baseline gap-1.5">
                <span className="font-headline-xl text-3xl font-bold text-on-surface">
                  {reports.length}
                </span>
                <span className="font-code-sm text-xs text-outline">in workflow</span>
              </div>
              <span className="font-code-sm text-xs px-1.5 py-0.5 rounded bg-secondary-container text-on-secondary-container font-bold">
                {reports.filter((r) => r.status === 'VERIFIED' || r.status === 'READY').length} VERIFIED
              </span>
            </div>
            <div className="flex items-center justify-between text-code-sm text-xs text-outline border-t border-surface-container/40 pt-1.5">
              <span>{reports[0]?.id || 'REP-001'}</span>
              <span className="text-secondary font-bold">SLA: OK</span>
            </div>
          </div>
        </div>

        {/* Main Grid: Workspaces (Left) + Dispatch Gate & Telemetry (Right) */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-space-lg">
          {/* Left Column (8 Cols): Assigned Project Workspaces & Priority Findings */}
          <div className="xl:col-span-8 flex flex-col gap-space-lg">
            {/* Assigned Project Workspaces */}
            <div className="bg-surface-container-lowest p-space-lg rounded-xl border border-surface-container/50 shadow-sm">
              <div className="flex items-center justify-between pb-space-sm border-b border-surface-container/40 mb-space-md">
                <div className="flex items-center gap-2">
                  <span className="material-symbols-outlined text-primary text-[20px]">
                    grid_view
                  </span>
                  <h2 className="font-headline-sm text-base font-semibold text-on-surface">
                    Assigned Project Workspaces
                  </h2>
                  <span className="font-code-sm text-xs px-2 py-0.5 rounded bg-surface-container text-secondary">
                    Active Scope
                  </span>
                </div>
                <button
                  onClick={() => onNavigate('security-admin')}
                  className="font-code-sm text-xs text-outline hover:text-on-surface flex items-center gap-1 cursor-pointer"
                >
                  <span>Repository Matrix</span>
                  <span className="material-symbols-outlined text-[14px]">navigate_next</span>
                </button>
              </div>

              {/* Dynamically Rendered Project Workspaces */}
              {allProjects.map((proj) => {
                const latestScan = scans.find((s) => s.projectId === proj.id && s.isLatest) || scans.find((s) => s.projectId === proj.id) || scans[0];
                const isCritical = proj.healthState === 'CRITICAL';
                return (
                  <div
                    key={proj.id}
                    className={`p-space-md rounded-xl bg-surface-container-low border ${
                      isCritical ? 'border-tertiary-container/50' : 'border-surface-container/40'
                    } mb-space-md relative overflow-hidden`}
                  >
                    {/* Project Headline */}
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-space-sm">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-headline-sm text-base font-bold text-on-surface">
                            {proj.id}
                          </span>
                          <span className="font-body-sm text-outline text-xs">
                            ({proj.name})
                          </span>
                          {(() => {
                            const isPhpBlocked =
                              proj.reportStatus === 'Blocked (PHP Prohibited)' ||
                              (proj as any).scan_status === 'BLOCKED_PROHIBITED_STACK' ||
                              proj.name?.toLowerCase().includes('php') ||
                              proj.tags?.some((t) => t.toLowerCase().includes('php')) ||
                              proj.project_type?.toLowerCase().includes('php');
                            if (isPhpBlocked) {
                              return (
                                <span className="px-2 py-0.5 rounded bg-red-950 text-red-200 border border-red-500 font-code-sm text-[10px] font-bold animate-pulse">
                                  🚫 PHP BLOCKED (§7.3)
                                </span>
                              );
                            }
                            return (
                              <span
                                className={`px-2 py-0.5 rounded ${
                                  isCritical
                                    ? 'bg-tertiary-container/30 text-tertiary'
                                    : 'bg-surface-container text-secondary'
                                } font-code-sm text-[10px] font-bold`}
                              >
                                • {proj.healthState || 'HEALTHY'} {proj.complianceScore ? `${proj.complianceScore}%` : ''}
                              </span>
                            );
                          })()}
                        </div>
                      </div>
                      <div className="font-code-sm text-xs text-outline flex items-center gap-2">
                        <span>Branch: {proj.default_branch || 'main'}</span>
                        <span>•</span>
                        <span className="text-secondary font-bold">
                          LATEST: {latestScan?.id || 'N/A'}
                        </span>
                      </div>
                    </div>

                    {/* Banner Graphic Card */}
                    <div className="w-full bg-gradient-to-r from-surface-container-high/60 via-surface-container to-surface-container-low p-4 rounded-xl border border-surface-container mb-3 flex items-center justify-between">
                      <div className="font-mono text-lg sm:text-xl font-bold tracking-wider text-on-surface select-none">
                        {proj.name}
                      </div>
                      <span className="font-code-sm text-xs px-2.5 py-1 rounded bg-surface-container-lowest text-primary font-bold border border-primary/30">
                        {latestScan?.pciScore || '100% Validated'}
                      </span>
                    </div>

                    {/* Engine Stages Strip */}
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-code-sm text-xs text-outline border-t border-surface-container/40 pt-2.5">
                      <div className="flex items-center gap-1.5 text-secondary">
                        <span className="material-symbols-outlined text-[16px]">check_circle</span>
                        <span>SAST Pass</span>
                      </div>
                      <div className="flex items-center gap-1.5 text-secondary">
                        <span className="material-symbols-outlined text-[16px]">check_circle</span>
                        <span>SCA Guard</span>
                      </div>
                      <div className="flex items-center gap-1.5 text-tertiary-fixed-dim">
                        <span className="material-symbols-outlined text-[16px]">warning</span>
                        <span>DAST Verified</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleInspectProject(proj)}
                          className="px-3 py-1.5 rounded-lg bg-primary text-on-primary font-code-sm text-xs font-semibold hover:bg-primary-container transition-colors flex items-center gap-1 cursor-pointer"
                        >
                          <span className="material-symbols-outlined text-[14px]">visibility</span>
                          <span>Inspect Dossier</span>
                        </button>
                        <button
                          onClick={() => {
                            const projScans = (scans || []).filter((s) => s.projectId === project.id);
                            const latest = projScans.find((s) => s.isLatest) || projScans[0];
                            if (latest && onSelectScan) {
                              onSelectScan(latest.id);
                            }
                            onNavigate('scan-details');
                          }}
                          className="px-3 py-1.5 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface font-code-sm text-xs flex items-center gap-1 transition-colors cursor-pointer"
                        >
                          <span>Triage Findings</span>
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Priority Assigned Findings Awaiting Triage */}
            <div className="bg-surface-container-lowest p-space-lg rounded-xl border border-surface-container/50 shadow-sm">
              <div className="flex items-center justify-between pb-space-sm border-b border-surface-container/40 mb-space-md">
                <div className="flex items-center gap-2">
                  <span className="material-symbols-outlined text-tertiary text-[20px]">
                    error
                  </span>
                  <h2 className="font-headline-sm text-base font-semibold text-on-surface">
                    Priority Assigned Findings Awaiting Triage
                  </h2>
                  <span className="px-2 py-0.5 rounded bg-tertiary-container/30 text-tertiary font-code-sm text-xs font-bold">
                    {activeFindings.length} Verified Actions
                  </span>
                </div>
                <span className="font-code-sm text-xs text-outline">
                  Real Findings from Automated AST
                </span>
              </div>

              <div className="space-y-space-md">
                {activeFindings.map((f) => {
                  const isCrit = f.severity === 'CRITICAL';
                  const isHigh = f.severity === 'HIGH';
                  return (
                    <div
                      key={f.id}
                      className="p-space-md rounded-xl bg-surface-container-low border border-surface-container/40 space-y-2"
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <span
                            className={`font-code-sm text-xs px-2 py-0.5 rounded ${
                              isCrit
                                ? 'bg-tertiary-container text-on-tertiary-container font-bold'
                                : isHigh
                                ? 'bg-tertiary/20 text-tertiary-fixed-dim font-bold'
                                : 'bg-primary/20 text-primary font-bold'
                            }`}
                          >
                            CVSS {f.cvss || (isCrit ? '9.1' : isHigh ? '7.5' : '5.3')}
                          </span>
                          <span
                            className={`font-code-sm text-xs font-bold ${
                              isCrit
                                ? 'text-tertiary'
                                : isHigh
                                ? 'text-tertiary-fixed-dim'
                                : 'text-primary'
                            }`}
                          >
                            {f.severity}
                          </span>
                          <span className="font-code-sm text-xs text-outline">
                            {f.id}
                          </span>
                        </div>
                        <span
                          className={`font-code-sm text-xs flex items-center gap-1 ${
                            isCrit ? 'text-tertiary' : 'text-outline'
                          }`}
                        >
                          <span className="material-symbols-outlined text-[14px]">timer</span>
                          {isCrit ? '24h SLA Ceiling' : '7d SLA Window'}
                        </span>
                      </div>
                      <div className="font-body-md font-semibold text-on-surface">
                        {f.cwe ? `${f.cwe}: ` : ''}{f.title}
                      </div>
                      <p className="font-body-sm text-outline text-xs">
                        {f.description}{' '}
                        {f.affectedComponent && (
                          <code className="text-on-surface bg-surface-container px-1 py-0.5 rounded">
                            {f.affectedComponent}
                          </code>
                        )}
                      </p>
                      <div className="font-code-sm text-xs text-outline flex items-center gap-2">
                        <span>Module: {f.module || 'SAST'}</span>
                        <span>•</span>
                        <span>Status: {resolvedIds.includes(f.id) ? 'Resolved' : (f.status || 'Active')}</span>
                        <span>•</span>
                        <span className="text-secondary">{f.cve || f.ruleId || 'Rule Verified'}</span>
                      </div>
                      <div className="flex items-center justify-end gap-2 pt-2 border-t border-surface-container/40 flex-wrap">
                        <button
                          onClick={() => setCodeSuggestionModalId(f.id)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary/10 hover:bg-primary/20 text-primary border border-primary/30 font-code-sm text-xs font-bold transition-colors cursor-pointer"
                        >
                          <span className="material-symbols-outlined text-[14px]">code_blocks</span>
                          <span>Code Fix (Diff)</span>
                        </button>
                        <button
                          onClick={() => showToast(`Assigned to developer for ${f.id}`)}
                          className="px-3 py-1.5 rounded-lg bg-surface-container text-outline hover:text-on-surface font-code-sm text-xs transition-colors cursor-pointer"
                        >
                          Assign Developer
                        </button>
                        <button
                          onClick={() => handleVerifyFix(f.id)}
                          className="px-3 py-1.5 rounded-lg bg-secondary text-on-secondary font-code-sm text-xs font-bold transition-colors cursor-pointer"
                        >
                          {resolvedIds.includes(f.id) ? 'Verified ✓' : 'Verify Fix'}
                        </button>
                        <button
                          onClick={() => onNavigate('decision-gate')}
                          className="px-3 py-1.5 rounded-lg bg-surface-container text-outline hover:text-on-surface font-code-sm text-xs transition-colors cursor-pointer"
                        >
                          Request Exception
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Right Column (4 Cols): Report Dispatch & Gate & Live Telemetry Feed */}
          <div className="xl:col-span-4 flex flex-col gap-space-lg">
            {/* Report Dispatch & Gate Card */}
            <div className="bg-surface-container-lowest p-space-lg rounded-xl border border-surface-container/50 shadow-md">
              <div className="flex items-center justify-between pb-space-sm border-b border-surface-container/40 mb-space-md">
                <div className="flex items-center gap-2">
                  <span className="material-symbols-outlined text-primary text-[20px]">
                    assignment
                  </span>
                  <h3 className="font-headline-sm text-base font-semibold text-on-surface">
                    Report Dispatch &amp; Gate
                  </h3>
                </div>
                <span className="font-code-sm text-xs text-outline">CISO Gate Node</span>
              </div>

              {/* Action Required Box */}
              {reports[0] && (() => {
                const primaryEval = evaluations[reports[0].id] || reportEvaluationService.getEvaluation(reports[0].id, {
                  projectId: reports[0].projectId,
                  projectName: reports[0].projectName,
                  title: reports[0].title,
                });

                return (
                  <div className="p-space-md rounded-xl bg-gradient-to-br from-secondary-container/20 to-surface-container-low border border-secondary-container/40 mb-space-md shadow-xs">
                    <div className="flex items-center justify-between gap-1 mb-1.5">
                      <div className="flex items-center gap-1.5 font-code-sm text-xs font-bold">
                        {primaryEval.stage === 'SCAN_VERIFIED' && (
                          <span className="flex items-center gap-1 text-secondary">
                            <span className="material-symbols-outlined text-[16px]">verified</span>
                            <span>ATTESTATION READY • PENDING EVALUATION</span>
                          </span>
                        )}
                        {primaryEval.stage === 'EVALUATION_REQUESTED' && (
                          <span className="flex items-center gap-1 text-sky-400 animate-pulse">
                            <span className="material-symbols-outlined text-[16px]">hourglass_top</span>
                            <span>EVALUATION REQUESTED • AWAITING ADMIN</span>
                          </span>
                        )}
                        {primaryEval.stage === 'UNDER_EVALUATION' && (
                          <span className="flex items-center gap-1 text-[#38bdf8] animate-pulse">
                            <span className="material-symbols-outlined text-[16px]">sync</span>
                            <span>UNDER ACTIVE EVALUATION • IN PROGRESS</span>
                          </span>
                        )}
                        {primaryEval.stage === 'EVALUATION_COMPLETED' && (
                          <span className="flex items-center gap-1 text-emerald-400">
                            <span className="material-symbols-outlined text-[16px]">check_circle</span>
                            <span>GATE EVALUATION COMPLETED • {primaryEval.decision || 'APPROVED'}</span>
                          </span>
                        )}
                      </div>

                      <span className="text-[10px] font-mono text-outline uppercase px-1.5 py-0.5 rounded bg-surface-container">
                        {primaryEval.stage}
                      </span>
                    </div>

                    <div className="font-body-md font-bold text-on-surface text-sm">
                      {reports[0].id} — {reports[0].title}
                    </div>

                    <div className="font-code-sm text-xs text-outline my-2 leading-relaxed">
                      <strong>Reviewer:</strong> {primaryEval.evaluatedBy || reports[0].generatedBy} ({reports[0].generatedRole})
                      <br />
                      <strong>Status:</strong> {reports[0].status} ({reports[0].framework || 'Compliance Gate'})
                      {primaryEval.stage === 'EVALUATION_REQUESTED' && (
                        <div className="mt-1 text-sky-300 font-mono text-[11px] flex items-center gap-1">
                          <span className="material-symbols-outlined text-[14px]">send</span>
                          <span>Dispatched to SecOps Admin by {primaryEval.submittedBy} at {primaryEval.submittedAt}</span>
                        </div>
                      )}
                      {primaryEval.stage === 'UNDER_EVALUATION' && (
                        <div className="mt-1 text-sky-300 font-mono text-[11px] flex items-center gap-1">
                          <span className="material-symbols-outlined text-[14px]">verified_user</span>
                          <span>SecOps Admin ({primaryEval.evaluatedBy}) evaluating gate evidence</span>
                        </div>
                      )}
                    </div>

                    <div className="flex items-center justify-between pt-2 border-t border-secondary-container/20 flex-wrap gap-2">
                      <span className="font-code-sm text-xs text-outline font-semibold">
                        Target: {reports[0].projectName} ({reports[0].projectId})
                      </span>

                      <div className="flex items-center gap-2">
                        {primaryEval.stage === 'SCAN_VERIFIED' ? (
                          <button
                            onClick={(e) => handleSendReportForEvaluation(reports[0], e)}
                            className="px-3 py-1.5 rounded-lg bg-[#38bdf8] text-black font-code-sm text-xs font-bold hover:bg-[#e06500] transition-colors cursor-pointer flex items-center gap-1 shadow-xs"
                            title="Dispatch push notification to Security Admin for evaluation"
                          >
                            <span className="material-symbols-outlined text-[15px]">send</span>
                            <span>Send for Evaluation</span>
                          </button>
                        ) : (
                          <button
                            onClick={() => setActiveModalReport(reports[0])}
                            className="px-3 py-1.5 rounded-lg bg-surface-container-high text-[#38bdf8] border border-[#38bdf8]/50 hover:bg-[#38bdf8]/20 font-code-sm text-xs font-bold transition-colors cursor-pointer flex items-center gap-1 shadow-xs"
                            title="View interactive evaluation lifecycle & live status"
                          >
                            <span className="material-symbols-outlined text-[15px]">timeline</span>
                            <span>Track Live Status</span>
                          </button>
                        )}

                        <button
                          onClick={() => onNavigate('decision-gate')}
                          className="px-2.5 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-bright text-on-surface font-code-sm text-xs font-semibold transition-colors cursor-pointer"
                        >
                          Dossier
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })()}

              {/* Ready for Submission Drafts */}
              <div className="space-y-space-xs">
                <div className="flex items-center justify-between mb-1">
                  <div className="font-label-caps text-[10px] text-outline uppercase">
                    SECURITY ATTESTATION REPORTS ({reports.length})
                  </div>
                  <span className="text-[10px] font-mono text-secondary">LIVE DISPATCH</span>
                </div>

                {reports.map((rep) => {
                  const repEval = evaluations[rep.id] || reportEvaluationService.getEvaluation(rep.id, {
                    projectId: rep.projectId,
                    projectName: rep.projectName,
                    title: rep.title,
                  });

                  return (
                    <div
                      key={rep.id}
                      onClick={() => setActiveModalReport(rep)}
                      className="p-space-sm rounded-xl bg-surface-container-low hover:bg-surface-container-high transition-all border border-surface-container/40 flex items-center justify-between cursor-pointer group"
                    >
                      <div className="flex items-center gap-2 truncate pr-2">
                        <span className="material-symbols-outlined text-outline group-hover:text-[#38bdf8] text-[18px] transition-colors">
                          description
                        </span>
                        <div className="truncate">
                          <div className="font-body-sm font-semibold text-xs text-on-surface truncate">
                            {rep.title}
                          </div>
                          <div className="font-code-sm text-[10px] text-outline flex items-center gap-2 mt-0.5">
                            <span>{rep.summaryMetrics?.score || 100}% score</span>
                            <span>•</span>
                            <span
                              className={`px-1.5 py-0.2 rounded text-[9px] font-bold uppercase ${
                                repEval.stage === 'SCAN_VERIFIED'
                                  ? 'bg-blue-500/15 text-blue-400 border border-blue-500/30'
                                  : repEval.stage === 'EVALUATION_REQUESTED'
                                  ? 'bg-sky-500/20 text-sky-400 border border-sky-500/40 animate-pulse'
                                  : repEval.stage === 'UNDER_EVALUATION'
                                  ? 'bg-[#38bdf8]/20 text-[#38bdf8] border border-[#38bdf8]/40 animate-pulse'
                                  : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                              }`}
                            >
                              {repEval.stage === 'SCAN_VERIFIED' && 'Ready to Send'}
                              {repEval.stage === 'EVALUATION_REQUESTED' && 'Waiting Admin'}
                              {repEval.stage === 'UNDER_EVALUATION' && 'In Progress'}
                              {repEval.stage === 'EVALUATION_COMPLETED' && 'Approved'}
                            </span>
                          </div>
                        </div>
                      </div>

                      {/* Action Button */}
                      <div className="shrink-0 flex items-center gap-1.5">
                        {repEval.stage === 'SCAN_VERIFIED' ? (
                          <button
                            onClick={(e) => handleSendReportForEvaluation(rep, e)}
                            className="px-2.5 py-1 rounded-lg bg-[#38bdf8] hover:bg-[#e06500] text-black font-mono text-[10px] font-bold flex items-center gap-1 shadow-xs cursor-pointer active:scale-95 transition-all"
                            title="Send Push Notification to Security Admin for Evaluation"
                            type="button"
                          >
                            <span>Send</span>
                            <span className="material-symbols-outlined text-[13px]">send</span>
                          </button>
                        ) : (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setActiveModalReport(rep);
                            }}
                            className="px-2.5 py-1 rounded-lg border border-[#38bdf8]/60 hover:bg-[#38bdf8]/20 text-[#38bdf8] font-mono text-[10px] font-bold flex items-center gap-1 transition-all cursor-pointer"
                            title="Track Live Evaluation Milestones"
                            type="button"
                          >
                            <span>Track</span>
                            <span className="material-symbols-outlined text-[13px]">timeline</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Automation Telemetry Live Feed */}
            <div className="bg-surface-container-lowest p-space-md rounded-xl border border-surface-container/50 shadow-md">
              <div className="flex items-center justify-between pb-space-xs border-b border-surface-container/40 mb-space-sm gap-2">
                <div className="flex items-center gap-1.5">
                  <span className="material-symbols-outlined text-secondary text-[18px]">
                    stream
                  </span>
                  <span className="font-code-sm text-xs font-semibold text-on-surface">
                    Automation Telemetry
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  {/* Mode switcher: Pipeline vs Audit */}
                  <div className="inline-flex rounded-lg bg-surface-container p-0.5 text-[10px] font-mono">
                    <button
                      onClick={() => {
                        setTelemetryTab('pipeline');
                        setIsStreamCleared(false);
                      }}
                      className={`px-2 py-0.5 rounded cursor-pointer transition-colors ${
                        telemetryTab === 'pipeline'
                          ? 'bg-surface-container-highest text-primary font-bold shadow-xs'
                          : 'text-outline hover:text-on-surface'
                      }`}
                    >
                      Pipeline
                    </button>
                    <button
                      onClick={() => {
                        setTelemetryTab('audit');
                        setIsStreamCleared(false);
                      }}
                      className={`px-2 py-0.5 rounded cursor-pointer transition-colors ${
                        telemetryTab === 'audit'
                          ? 'bg-surface-container-highest text-primary font-bold shadow-xs'
                          : 'text-outline hover:text-on-surface'
                      }`}
                    >
                      Server Audit
                    </button>
                  </div>

                  <span className="font-label-caps text-[10px] text-secondary flex items-center gap-1 whitespace-nowrap">
                    <span
                      className={`w-1.5 h-1.5 rounded-full bg-secondary ${
                        activeRunningScan ? 'animate-ping' : ''
                      }`}
                    ></span>
                    {activeRunningScan ? 'STREAMING' : allScans.length > 0 ? 'SYNCHRONIZED' : 'STANDBY'}
                  </span>
                </div>
              </div>

              {/* Feed Content */}
              <div className="space-y-1.5 font-mono text-[11px] text-outline max-h-64 overflow-y-auto pr-1">
                {isStreamCleared ? (
                  <div className="py-6 text-center text-outline">
                    <span className="material-symbols-outlined text-2xl text-outline mb-1">clear_all</span>
                    <p className="text-xs">Telemetry buffer cleared by operator.</p>
                    <button
                      onClick={() => setIsStreamCleared(false)}
                      className="mt-2 text-xs text-primary hover:underline cursor-pointer inline-flex items-center gap-1"
                    >
                      <span className="material-symbols-outlined text-[14px]">refresh</span>
                      Restore Stream
                    </button>
                  </div>
                ) : telemetryTab === 'pipeline' ? (
                  scanTelemetryLogs.length > 0 ? (
                    scanTelemetryLogs.map((logStr, idx) => {
                      const match = logStr.match(/^(\[[^\]]+\])\s*(\[[^\]]+\])?\s*(.*)$/);
                      if (match) {
                        const [, time, tag, rest] = match;
                        const isWarn = tag && (tag.includes('WARN') || tag.includes('ALERT'));
                        const isErr = tag && (tag.includes('ERR') || tag.includes('FAIL'));
                        return (
                          <div key={idx} className="leading-snug">
                            <span className="text-outline">{time}</span>{' '}
                            {tag && (
                              <span
                                className={`font-semibold ${
                                  isErr
                                    ? 'text-red-400'
                                    : isWarn
                                    ? 'text-sky-400'
                                    : 'text-secondary'
                                }`}
                              >
                                {tag}
                              </span>
                            )}{' '}
                            <span className="text-on-surface">{rest}</span>
                          </div>
                        );
                      }
                      return (
                        <div key={idx} className="leading-snug text-on-surface">
                          {logStr}
                        </div>
                      );
                    })
                  ) : (
                    <div className="space-y-1.5 text-[11px]">
                      <div className="leading-snug">
                        <span className="text-secondary">[DAEMON]</span> sentinel-agent-v4.19.2 active on SecOps Node 04
                      </div>
                      <div className="leading-snug">
                        <span className="text-primary">[STATUS]</span> Engine clusters standby (SAST, DAST, SCA, Secrets, IaC)
                      </div>
                      <div className="leading-snug text-outline">
                        <span className="text-outline">[PIPELINE]</span> No active scans currently running.
                      </div>
                      <div className="leading-snug pt-2 flex items-center justify-between border-t border-surface-container/30">
                        <span className="text-xs text-outline">Ready for automated validation</span>
                        <button
                          onClick={() => onNavigate('scan-launcher')}
                          className="px-2 py-1 rounded bg-primary/20 text-primary hover:bg-primary/30 text-xs font-semibold cursor-pointer transition-colors"
                        >
                          Launch Scan &rarr;
                        </button>
                      </div>
                    </div>
                  )
                ) : auditEvents.length > 0 ? (
                  auditEvents.slice(0, 10).map((evt) => (
                    <div key={evt.id} className="leading-snug">
                      <span className="text-outline">
                        [
                        {evt.timestamp
                          ? evt.timestamp.includes('T')
                            ? evt.timestamp.split('T')[1].substring(0, 8)
                            : evt.timestamp.split(' ')[1] || evt.timestamp
                          : 'UTC'}
                        ]
                      </span>{' '}
                      <span
                        className={`font-semibold ${
                          evt.status === 'SUCCESS'
                            ? 'text-secondary'
                            : evt.status === 'WARNING'
                            ? 'text-sky-400'
                            : 'text-red-400'
                        }`}
                      >
                        [{evt.category || 'AUDIT'}]
                      </span>{' '}
                      <span className="text-on-surface">{evt.action}</span>
                      {evt.actor && (
                        <span className="text-outline"> ({evt.actor.split('@')[0]})</span>
                      )}
                    </div>
                  ))
                ) : (
                  <div className="py-4 text-center text-outline text-xs">
                    No system audit events recorded yet.
                  </div>
                )}
              </div>

              <div className="flex items-center justify-between text-code-sm text-[10px] text-outline pt-2 border-t border-surface-container/40 mt-2">
                <span>
                  {telemetryTab === 'pipeline'
                    ? latestScan
                      ? `Target: ${latestScan.projectName || latestScan.id}`
                      : 'Daemon: sentinel-agent-v4.19.2 (Idle)'
                    : `PostgreSQL Audit Ledger (${auditEvents.length} events)`}
                </span>
                <button
                  onClick={() => {
                    if (isStreamCleared) {
                      setIsStreamCleared(false);
                      showToast('Telemetry stream reconnected');
                    } else {
                      setIsStreamCleared(true);
                      showToast('Telemetry buffer cleared');
                    }
                  }}
                  className="hover:text-on-surface cursor-pointer text-primary"
                >
                  {isStreamCleared ? 'Restore Stream' : 'Clear Stream'}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Project Security Dossier & Detailed Findings Drawer */}
      <ProjectDetailsDrawer
        project={selectedProject}
        isOpen={isDrawerOpen}
        onClose={() => setIsDrawerOpen(false)}
        onNavigate={onNavigate}
        scans={scans}
        reports={reports}
        onSelectScan={onSelectScan}
        onTriggerScan={(projId) => {
          if (onTriggerScan) {
            onTriggerScan(projId);
          } else {
            if (onSelectProjectForScanHistory) {
              onSelectProjectForScanHistory(projId);
            }
            onNavigate('scan-launcher');
          }
        }}
        onAddScan={onAddScan}
      />

      {/* Toast Notification */}
      {toastMessage && (
        <div className="fixed bottom-6 right-6 z-50 flex items-center gap-2 px-4 py-3 bg-surface-container-highest text-on-surface rounded-xl shadow-2xl border border-primary/40 animate-in fade-in slide-in-from-bottom-3">
          <span className="material-symbols-outlined text-secondary text-[20px]">
            info
          </span>
          <span className="font-body-sm text-body-sm font-semibold">
            {toastMessage}
          </span>
        </div>
      )}

      {/* Code Suggestion & Patch Modifier Modal */}
      {codeSuggestionModalId && (
        <FindingCodeSuggestionModal
          findingId={codeSuggestionModalId}
          onClose={() => setCodeSuggestionModalId(null)}
          onToast={showToast}
        />
      )}

      {/* Live Report Evaluation Lifecycle Modal */}
      {activeModalReport && (
        <ReportLiveStatusModal
          reportId={activeModalReport.id}
          reportTitle={activeModalReport.title}
          projectId={activeModalReport.projectId}
          projectName={activeModalReport.projectName}
          userRole={userRole || 'security-user'}
          userName="Sunil Saini"
          onClose={() => setActiveModalReport(null)}
          onNavigate={onNavigate}
          onStatusChange={(updated) => {
            setEvaluations((prev) => ({ ...prev, [updated.reportId]: updated }));
          }}
        />
      )}
    </div>
  );
};
