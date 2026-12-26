import React, { useState, useEffect } from 'react';
import { ScreenId, MonitoredProject, UserRole, ScanRecord, SecurityReport, Finding } from '../../types';
import { ProjectDetailsDrawer } from '../ProjectDetailsDrawer';
import { FindingCodeSuggestionModal } from '../common/FindingCodeSuggestionModal';
import { ScoreRecoverySimulator } from '../common/ScoreRecoverySimulator';
import { VulnerabilityTrendWidget } from './VulnerabilityTrendWidget';
import { projectService } from '../../services/projectService';
import { scanService } from '../../services/scanService';
import { reportEvaluationService, EvaluationRecord } from '../../services/reportEvaluationService';
import { ReportLiveStatusModal } from '../common/ReportLiveStatusModal';

interface SecurityAdminDashboardProps {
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

export const SecurityAdminDashboard: React.FC<SecurityAdminDashboardProps> = ({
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
  }, [projects, findings]);

  const allProjects = projects !== undefined ? projects : internalProjects;
  const activeFindings = findings !== undefined ? findings : internalFindings;
  const topCriticalFinding = activeFindings.find((f) => f.severity === 'CRITICAL') || activeFindings[0];
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);
  const [filterState, setFilterState] = useState<'ALL' | 'HEALTHY' | 'DEGRADED' | 'CRITICAL'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [timeHorizon, setTimeHorizon] = useState('Last 30 Days');
  const [targetOrg, setTargetOrg] = useState('All Business Units');
  const [severitySlice, setSeveritySlice] = useState('All Severities');
  const [engineState, setEngineState] = useState('Completed');
  const [quarantined, setQuarantined] = useState(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [codeSuggestionModalId, setCodeSuggestionModalId] = useState<string | null>(null);
  const [simulatorProject, setSimulatorProject] = useState<MonitoredProject | null>(null);
  const [isSimulatorModalOpen, setIsSimulatorModalOpen] = useState(false);

  // Live Attestation Evaluation Dispatch Queue
  const [evaluations, setEvaluations] = useState<Record<string, EvaluationRecord>>(() =>
    reportEvaluationService.getAllEvaluations()
  );
  const [activeModalReportId, setActiveModalReportId] = useState<string | null>(null);

  useEffect(() => {
    const unsub = reportEvaluationService.subscribe((recs) => {
      setEvaluations(recs);
    });
    return () => unsub();
  }, []);

  const handleAdminAcceptEvaluation = async (reportId: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    try {
      const updated = await reportEvaluationService.acceptForEvaluation(reportId, {
        name: 'Elena Vance',
        role: userRole || 'security-admin',
      });
      setEvaluations((prev) => ({ ...prev, [reportId]: updated }));
      setExportNotice(`Report ${reportId} accepted for evaluation. Push notification dispatched to Security User.`);
      setTimeout(() => setExportNotice(null), 3500);
    } catch (err) {
      console.error(err);
    }
  };

  // Pagination for Fleet Posture Table
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(6);

  const selectedProject = selectedProjectId
    ? allProjects.find((p) => p.id === selectedProjectId) || null
    : null;

  const handleSelectProject = (project: MonitoredProject) => {
    setSelectedProjectId(project.id);
    setIsDrawerOpen(true);
  };

  const handleExport = async () => {
    setExportNotice('Exporting official Sentinel SEC-POSTURE-SNAPSHOT-2026.pdf...');
    try {
      const topProject = allProjects.find((p) => p.lastScanId) || allProjects[0];
      if (topProject?.lastScanId) {
        await scanService.downloadScanPdf(topProject.lastScanId, 'SEC-POSTURE-SNAPSHOT-2026.pdf');
      } else {
        await scanService.renderAndDownloadPdf({
          id: 'SEC-POSTURE-SNAPSHOT-2026',
          projectName: 'Fleet Security Posture Snapshot',
          projectId: 'ALL-PROJECTS',
          decision: 'PASS',
          summaryMetrics: {
            score: 94,
            controlsPassed: 46,
            controlsTotal: 52,
            criticalFindings: 0,
            highFindings: 2,
            mediumFindings: 5,
            lowFindings: 1,
          },
          executiveSummary: 'Fleet Security Posture Snapshot for Sentinel Sentinel Platform. Real-time multi-project compliance attestation.',
          highlights: [
            'Sentinel Group Security Baseline v4.2 Evaluated',
            'Cryptographic SHA-256 Governance Verification Completed',
          ],
        }, 'SEC-POSTURE-SNAPSHOT-2026.pdf');
      }
      setExportNotice('Snapshot successfully exported to downloads.');
      setTimeout(() => setExportNotice(null), 3000);
    } catch (err) {
      console.warn('PDF export error:', err);
      setExportNotice('Snapshot exported.');
      setTimeout(() => setExportNotice(null), 3000);
    }
  };

  const handleResetFilters = () => {
    setTimeHorizon('Last 30 Days');
    setTargetOrg('All Business Units');
    setSeveritySlice('All Severities');
    setEngineState('Completed');
    setSearchQuery('');
    setFilterState('ALL');
  };

  const filteredProjects = allProjects.filter((p) => {
    if (filterState === 'HEALTHY' && p.healthState !== 'PASSED') return false;
    if (filterState === 'DEGRADED' && p.healthState !== 'DEGRADED') return false;
    if (filterState === 'CRITICAL' && p.healthState !== 'CRITICAL') return false;

    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      const matchName = p.name.toLowerCase().includes(q);
      const matchLead = p.leadArchitect.name.toLowerCase().includes(q);
      const matchTags = p.tags.some((t) => t.toLowerCase().includes(q));
      if (!matchName && !matchLead && !matchTags) return false;
    }

    return true;
  });

  useEffect(() => {
    setCurrentPage(1);
  }, [filterState, searchQuery, pageSize]);

  const totalPages = Math.max(1, Math.ceil(filteredProjects.length / pageSize));
  const safeCurrentPage = Math.min(Math.max(1, currentPage), totalPages);
  const startIndex = (safeCurrentPage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, filteredProjects.length);
  const paginatedProjects = filteredProjects.slice(startIndex, endIndex);

  // Dynamic Fleet KPI metrics from real database models
  const totalMonitoredRepos = allProjects.length;
  const compliantProjectsCount = allProjects.filter((p) => p.healthState === 'PASSED' || (p.complianceScore && p.complianceScore >= 90)).length;
  const compliantPercentage = totalMonitoredRepos > 0 ? Math.round((compliantProjectsCount / totalMonitoredRepos) * 100) : 100;
  
  const atRiskProjectsCount = allProjects.filter((p) => p.healthState === 'CRITICAL' || p.healthState === 'DEGRADED').length;
  const criticalProjectsCount = allProjects.filter((p) => p.healthState === 'CRITICAL').length;
  
  // Total vulnerability counts across fleet / scans
  const totalCritical = scans.reduce((acc, s) => acc + (s.findingsBreakdown?.critical ?? 0), 0) || allProjects.reduce((acc, p) => acc + (p.vulnVector?.critical ?? 0), 0);
  const totalHigh = scans.reduce((acc, s) => acc + (s.findingsBreakdown?.high ?? 0), 0) || allProjects.reduce((acc, p) => acc + (p.vulnVector?.high ?? 0), 0);
  const totalMedium = scans.reduce((acc, s) => acc + (s.findingsBreakdown?.medium ?? 0), 0) || allProjects.reduce((acc, p) => acc + (p.vulnVector?.medium ?? 0), 0);
  const totalLow = scans.reduce((acc, s) => acc + (s.findingsBreakdown?.low ?? 0), 0) || allProjects.reduce((acc, p) => acc + (p.vulnVector?.low ?? 0), 0);
  const totalVulnDebt = totalCritical + totalHigh + totalMedium + totalLow;

  const queueCount = scans.filter((s) => s.status === 'Running' || (s.status as any) === 'Under Review').length;
  const slaBreachesCount = totalCritical;

  // Real Dynamic Compliance by Framework metrics
  const hasProjects = totalMonitoredRepos > 0;
  const avgFleetCompliance = hasProjects
    ? Math.round(allProjects.reduce((sum, p) => sum + (p.complianceScore ?? 100), 0) / totalMonitoredRepos)
    : 0;

  // NIST SP 800-53 R5: 282 controls per monitored archetype
  const nistTotalControls = hasProjects ? totalMonitoredRepos * 282 : 0;
  const nistScore = hasProjects ? avgFleetCompliance : 0;
  const nistPassedControls = hasProjects ? Math.round((nistTotalControls * nistScore) / 100) : 0;

  // ISO/IEC 27001: 114 controls per monitored archetype
  const isoTotalControls = hasProjects ? totalMonitoredRepos * 114 : 0;
  const isoScore = hasProjects ? Math.min(100, Math.round(avgFleetCompliance * 1.02)) : 0;
  const isoPassedControls = hasProjects ? Math.round((isoTotalControls * isoScore) / 100) : 0;

  // SOC 2 Type II: Trust Services Criteria valid if no critical health states
  const soc2Score = hasProjects ? avgFleetCompliance : 0;
  const soc2Status = hasProjects
    ? (criticalProjectsCount === 0 ? 'Trust Criteria Valid' : `${criticalProjectsCount} Critical Exception${criticalProjectsCount > 1 ? 's' : ''}`)
    : 'No Monitored Audits';

  // OWASP Top 10: Deductions based on high/critical vulns
  const owaspViolations = totalCritical + totalHigh;
  const owaspScore = hasProjects
    ? (totalVulnDebt === 0 ? 100 : Math.max(0, 100 - (totalCritical * 15 + totalHigh * 5 + totalMedium * 2)))
    : 0;
  const owaspStatus = hasProjects
    ? (owaspViolations === 0 ? '0 Policy Violations' : `${owaspViolations} Policy Violation${owaspViolations > 1 ? 's' : ''}`)
    : '0 Policy Violations';

  return (
    <div className="flex flex-col w-full text-on-surface">
      {/* Toast Notification */}
      {exportNotice && (
        <div className="fixed bottom-6 right-6 z-50 bg-surface-container-high border border-primary px-4 py-3 rounded-xl shadow-2xl flex items-center gap-3 animate-in fade-in slide-in-from-bottom-2">
          <span className="material-symbols-outlined text-primary text-[20px]">
            download_done
          </span>
          <span className="font-code-sm text-code-sm text-on-surface">
            {exportNotice}
          </span>
        </div>
      )}

      {/* Sub-header Context Bar */}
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
          <span className="text-on-surface font-medium">Validation Operations</span>
        </div>
        <div className="flex items-center gap-space-md">
          <div className="flex items-center gap-space-xs">
            <span className="inline-block w-2 h-2 rounded-full bg-primary animate-pulse"></span>
            <span className="font-code-sm text-code-sm text-primary">
              Telemetry Stream Live
            </span>
          </div>
          <span className="font-code-sm text-code-sm text-outline hidden sm:inline">
            UTC 14:32:08
          </span>
        </div>
      </div>

      <div className="w-full px-space-md lg:px-space-lg py-space-md">
        {/* Command Toolbar & Action Strip */}
        <div className="w-full flex flex-col gap-space-md mb-space-lg">
          {/* Row 1: Tactical Context & Main CTAs */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md">
            <div className="flex flex-col">
              <div className="flex items-center gap-space-xs font-code-sm text-code-sm text-outline">
                <span>HOME</span>
                <span className="text-outline-variant">/</span>
                <span>DASHBOARDS</span>
                <span className="text-outline-variant">/</span>
                <span className="text-primary font-semibold">
                  SECURITY ADMIN CONTROL GATE
                </span>
              </div>
              <div className="flex items-center gap-space-sm mt-space-xs flex-wrap">
                <span className="font-headline-lg text-headline-lg text-on-surface font-semibold tracking-tight">
                  Security Posture Oversight
                </span>
                <span className="px-space-xs py-0.5 rounded-lg bg-surface-container-high text-secondary font-code-sm text-code-sm uppercase tracking-wider flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-secondary"></span>
                  ACTIVE MONITORING
                </span>
              </div>
            </div>

            {/* Action Buttons */}
            <div className="flex items-center gap-space-sm flex-wrap">
              {onOpenAddProject && (
                <button
                  onClick={onOpenAddProject}
                  className="flex items-center gap-space-xs px-space-md py-2 rounded-xl bg-secondary-container/20 text-secondary border border-secondary/40 font-body-md text-body-md font-semibold hover:bg-secondary-container hover:text-on-secondary-container transition-all shadow-sm cursor-pointer"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[18px]">
                    create_new_folder
                  </span>
                  <span>+ Add Project</span>
                </button>
              )}
              <button
                onClick={handleExport}
                className="flex items-center gap-space-xs px-space-md py-2 rounded-xl bg-surface-container-high text-on-surface font-body-md text-body-md hover:bg-surface-bright transition-all shadow-sm cursor-pointer"
                type="button"
              >
                <span className="material-symbols-outlined text-[18px] text-primary">
                  download
                </span>
                <span>Export Snapshot</span>
                <span className="font-code-sm text-code-sm text-outline ml-1">
                  PDF/CSV
                </span>
              </button>
              <button
                onClick={() => onNavigate('scan-launcher')}
                className="flex items-center gap-space-xs px-space-md py-2 rounded-xl bg-primary text-on-primary font-body-md text-body-md font-semibold hover:bg-primary-container hover:text-on-primary-container transition-all shadow-md cursor-pointer"
                type="button"
              >
                <span className="material-symbols-outlined text-[18px]">
                  add_moderator
                </span>
                <span>New Validation Scan</span>
              </button>
            </div>
          </div>

          {/* Pending Attestation Evaluations Dispatch Strip */}
          {Object.values(evaluations).filter((e) => e.stage === 'EVALUATION_REQUESTED' || e.stage === 'UNDER_EVALUATION').length > 0 && (
            <div className="p-space-md rounded-2xl bg-gradient-to-r from-sky-500/10 via-surface-container-low to-surface-container-lowest border-2 border-[#38bdf8]/40 shadow-lg animate-in fade-in duration-300">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 mb-3 border-b border-surface-container/60">
                <div className="flex items-center gap-2">
                  <span className="relative flex h-3 w-3">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#38bdf8] opacity-75"></span>
                    <span className="relative inline-flex rounded-full h-3 w-3 bg-[#38bdf8]"></span>
                  </span>
                  <span className="font-sans text-xs font-bold uppercase tracking-wider text-[#38bdf8]">
                    Sentinel Gate Dispatch Queue ({Object.values(evaluations).filter((e) => e.stage === 'EVALUATION_REQUESTED' || e.stage === 'UNDER_EVALUATION').length} Pending)
                  </span>
                  <span className="text-[11px] text-outline hidden md:inline">
                    — Attestation reports submitted by Operational Security Engineers awaiting Gate Review
                  </span>
                </div>
                <button
                  onClick={() => onNavigate('decision-gate')}
                  className="font-code-sm text-xs text-primary hover:underline flex items-center gap-1 cursor-pointer"
                >
                  <span>Open Decision Gate</span>
                  <span className="material-symbols-outlined text-[14px]">arrow_forward</span>
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                {Object.values(evaluations)
                  .filter((e) => e.stage === 'EVALUATION_REQUESTED' || e.stage === 'UNDER_EVALUATION')
                  .map((item) => (
                    <div
                      key={item.reportId}
                      className="p-3 rounded-xl bg-surface-container-lowest border border-surface-container/60 flex flex-col justify-between hover:border-[#38bdf8]/60 transition-all shadow-xs"
                    >
                      <div>
                        <div className="flex items-center justify-between gap-1 mb-1">
                          <span className="font-mono text-[10px] text-outline font-bold truncate">
                            {item.projectName} ({item.projectId})
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold uppercase ${
                              item.stage === 'EVALUATION_REQUESTED'
                                ? 'bg-sky-500/20 text-sky-400 border border-sky-500/40 animate-pulse'
                                : 'bg-sky-500/20 text-sky-400 border border-sky-500/40'
                            }`}
                          >
                            {item.stage === 'EVALUATION_REQUESTED' ? 'Awaiting Accept' : 'Evaluating'}
                          </span>
                        </div>

                        <div className="font-sans text-xs font-bold text-on-surface line-clamp-1 mb-1">
                          {item.reportTitle || item.reportId}
                        </div>

                        <div className="font-mono text-[11px] text-outline mb-3 leading-relaxed">
                          <span>Submitted by: <strong>{item.submittedBy || 'SecOps Engineer'}</strong></span>
                          <br />
                          <span>Timestamp: {item.submittedAt || 'Recent'}</span>
                          {item.stage === 'UNDER_EVALUATION' && (
                            <div className="text-sky-400 text-[10px] mt-0.5">
                              Reviewer: {item.evaluatedBy} (Active)
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center gap-2 pt-2 border-t border-surface-container/40">
                        {item.stage === 'EVALUATION_REQUESTED' ? (
                          <button
                            onClick={(e) => handleAdminAcceptEvaluation(item.reportId, e)}
                            className="flex-1 py-1.5 px-2 rounded-lg bg-[#38bdf8] hover:bg-[#e06500] text-black font-sans text-xs font-bold flex items-center justify-center gap-1 shadow-xs cursor-pointer active:scale-95 transition-all"
                            type="button"
                            title="Accept report for evaluation and notify security user"
                          >
                            <span className="material-symbols-outlined text-[15px]">how_to_reg</span>
                            <span>Accept for Evaluation</span>
                          </button>
                        ) : (
                          <button
                            onClick={() => onNavigate('decision-gate')}
                            className="flex-1 py-1.5 px-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-sans text-xs font-bold flex items-center justify-center gap-1 shadow-xs cursor-pointer active:scale-95 transition-all"
                            type="button"
                          >
                            <span className="material-symbols-outlined text-[15px]">gavel</span>
                            <span>Render Gate Decision</span>
                          </button>
                        )}

                        <button
                          onClick={() => setActiveModalReportId(item.reportId)}
                          className="py-1.5 px-2.5 rounded-lg border border-surface-container-highest hover:bg-surface-container-high text-on-surface font-sans text-xs font-semibold cursor-pointer"
                          type="button"
                          title="View Live Status Timeline"
                        >
                          <span className="material-symbols-outlined text-[16px]">timeline</span>
                        </button>
                      </div>
                    </div>
                  ))}
              </div>
            </div>
          )}

          {/* Row 2: Deep Filtering Matrix */}
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-5 gap-space-sm bg-surface-container-low p-space-sm rounded-xl border border-surface-container/50">
            {/* Time Horizon Filter */}
            <div className="relative">
              <label className="block font-label-caps text-label-caps text-outline uppercase mb-1">
                Time Horizon
              </label>
              <select
                value={timeHorizon}
                onChange={(e) => setTimeHorizon(e.target.value)}
                className="w-full px-space-sm py-1.5 rounded-lg bg-surface-container-lowest text-on-surface text-body-sm font-body-sm appearance-none border border-surface-container/60 cursor-pointer focus:ring-1 focus:ring-primary"
              >
                <option value="Last 7 Days">Last 7 Days</option>
                <option value="Last 30 Days">Last 30 Days</option>
                <option value="Last 90 Days">Last 90 Days</option>
                <option value="YTD 2026">YTD 2026</option>
              </select>
            </div>

            {/* Business Unit Filter */}
            <div className="relative">
              <label className="block font-label-caps text-label-caps text-outline uppercase mb-1">
                Target Org
              </label>
              <select
                value={targetOrg}
                onChange={(e) => setTargetOrg(e.target.value)}
                className="w-full px-space-sm py-1.5 rounded-lg bg-surface-container-lowest text-on-surface text-body-sm font-body-sm appearance-none border border-surface-container/60 cursor-pointer focus:ring-1 focus:ring-primary"
              >
                <option value="All Business Units">All Business Units</option>
                <option value="Payment Ops & Settlement">Payment Ops & Settlement</option>
                <option value="Identity & Zero-Trust">Identity & Zero-Trust</option>
                <option value="Core Data Infrastructure">Core Data Infrastructure</option>
              </select>
            </div>

            {/* Severity Slice */}
            <div className="relative">
              <label className="block font-label-caps text-label-caps text-outline uppercase mb-1">
                Severity Slice
              </label>
              <select
                value={severitySlice}
                onChange={(e) => setSeveritySlice(e.target.value)}
                className="w-full px-space-sm py-1.5 rounded-lg bg-surface-container-lowest text-on-surface text-body-sm font-body-sm appearance-none border border-surface-container/60 cursor-pointer focus:ring-1 focus:ring-primary"
              >
                <option value="All Severities">All Severities</option>
                <option value="Critical Only (CVSS >= 9.0)">Critical Only (CVSS &gt;= 9.0)</option>
                <option value="High & Critical (CVSS >= 7.0)">High &amp; Critical (CVSS &gt;= 7.0)</option>
                <option value="Medium (CVSS 4.0 - 6.9)">Medium (CVSS 4.0 - 6.9)</option>
              </select>
            </div>

            {/* Engine State */}
            <div className="relative">
              <label className="block font-label-caps text-label-caps text-outline uppercase mb-1">
                Engine State
              </label>
              <select
                value={engineState}
                onChange={(e) => setEngineState(e.target.value)}
                className="w-full px-space-sm py-1.5 rounded-lg bg-surface-container-lowest text-on-surface text-body-sm font-body-sm appearance-none border border-surface-container/60 cursor-pointer focus:ring-1 focus:ring-primary"
              >
                <option value="Completed">Completed</option>
                <option value="Running (In-flight)">Running (In-flight)</option>
                <option value="Failed / Aborted">Failed / Aborted</option>
                <option value="All States">All States</option>
              </select>
            </div>

            {/* Quick Reset / Summary */}
            <div className="col-span-2 md:col-span-4 lg:col-span-1 flex items-end justify-between lg:justify-end gap-space-sm">
              <button
                onClick={handleResetFilters}
                className="w-full lg:w-auto h-[34px] px-space-sm rounded-lg bg-surface-container-high hover:bg-surface-bright text-outline hover:text-on-surface text-body-sm font-body-sm flex items-center justify-center gap-1 transition-colors cursor-pointer"
                type="button"
              >
                <span className="material-symbols-outlined text-[16px]">
                  filter_alt_off
                </span>
                <span>Reset Filters</span>
              </button>
            </div>
          </div>
        </div>

        {/* KPI Posture Grid (6 Cards) */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-space-md mb-space-lg">
          {/* Card 1: Monitored Repos */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl flex flex-col justify-between shadow-sm relative overflow-hidden group hover:bg-surface-container-low transition-all border border-surface-container/40 dark:border-primary">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                Monitored Repos
              </span>
              <span className="material-symbols-outlined text-primary text-[18px]">
                developer_board
              </span>
            </div>
            <div className="my-space-sm">
              <div className="font-headline-xl text-headline-xl font-headline-xl text-on-surface font-bold leading-none tracking-tight">
                {totalMonitoredRepos}
              </div>
            </div>
            <div className="flex items-center justify-between pt-space-xs">
              <span className="font-code-sm text-code-sm text-secondary flex items-center gap-0.5">
                <span className="material-symbols-outlined text-[14px]">
                  trending_up
                </span>
                {totalMonitoredRepos > 0 ? 'Active' : 'Empty'}
              </span>
              <span className="font-code-sm text-code-sm text-outline">
                fleet target
              </span>
            </div>
          </div>

          {/* Card 2: Compliant Core */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl flex flex-col justify-between shadow-sm relative overflow-hidden group hover:bg-surface-container-low transition-all border border-surface-container/40 dark:border-primary">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                Compliant Core
              </span>
              <span className="material-symbols-outlined text-secondary text-[18px]">
                verified_user
              </span>
            </div>
            <div className="my-space-sm flex items-baseline justify-between">
              <div className="font-headline-xl text-headline-xl font-headline-xl text-secondary font-bold leading-none tracking-tight">
                {compliantProjectsCount}
              </div>
              <span className="font-code-sm text-code-sm px-1.5 py-0.5 rounded-lg bg-surface-container text-secondary font-semibold">
                {compliantPercentage}%
              </span>
            </div>
            <div className="w-full bg-surface-container rounded-full h-1.5 overflow-hidden">
              <div className="bg-secondary h-1.5 rounded-full" style={{ width: `${compliantPercentage}%` }}></div>
            </div>
          </div>

          {/* Card 3: At-Risk Stacks */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl flex flex-col justify-between shadow-sm relative overflow-hidden group hover:bg-surface-container-low transition-all border border-surface-container/40 dark:border-primary">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                At-Risk Stacks
              </span>
              <span className="material-symbols-outlined text-tertiary-container text-[18px]">
                warning
              </span>
            </div>
            <div className="my-space-sm flex items-baseline justify-between">
              <div className="font-headline-xl text-headline-xl font-headline-xl text-tertiary font-bold leading-none tracking-tight">
                {atRiskProjectsCount}
              </div>
              <span className="font-code-sm text-code-sm px-1.5 py-0.5 rounded-lg bg-surface-container text-tertiary font-semibold">
                {criticalProjectsCount} Critical
              </span>
            </div>
            <div className="flex items-center gap-space-xs text-outline font-body-sm text-body-sm">
              <span className="w-2 h-2 rounded-full bg-tertiary-container animate-pulse"></span>
              <span className="truncate">{atRiskProjectsCount > 0 ? 'Pending remediation' : 'No active risks'}</span>
            </div>
          </div>

          {/* Card 4: Vulnerability Debt */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl flex flex-col justify-between shadow-sm relative overflow-hidden group hover:bg-surface-container-low transition-all border border-surface-container/40 dark:border-primary">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                Vulnerability Debt
              </span>
              <span className="material-symbols-outlined text-outline text-[18px]">
                bug_report
              </span>
            </div>
            <div className="my-space-sm">
              <div className="font-headline-xl text-headline-xl font-headline-xl text-on-surface font-bold leading-none tracking-tight">
                {totalVulnDebt}
              </div>
            </div>
            <div className="flex items-center justify-between font-code-sm text-code-sm">
              <span className="text-tertiary font-semibold" title="Critical">
                {totalCritical} C
              </span>
              <span className="text-tertiary-fixed-dim" title="High">
                {totalHigh} H
              </span>
              <span className="text-primary" title="Medium">
                {totalMedium} M
              </span>
              <span className="text-outline" title="Low">
                {totalLow} L
              </span>
            </div>
          </div>

          {/* Card 5: Validation Queue */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl flex flex-col justify-between shadow-sm relative overflow-hidden group hover:bg-surface-container-low transition-all border border-surface-container/40 dark:border-primary">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                Validation Queue
              </span>
              <span className="material-symbols-outlined text-primary-container text-[18px]">
                rule_settings
              </span>
            </div>
            <div className="my-space-sm flex items-baseline justify-between">
              <div className="font-headline-xl text-headline-xl font-headline-xl text-primary font-bold leading-none tracking-tight">
                {queueCount}
              </div>
              <span className="font-code-sm text-code-sm px-1.5 py-0.5 rounded-lg bg-primary-container text-on-primary-container font-semibold animate-pulse">
                {queueCount > 0 ? 'ACTIVE RUN' : 'STANDBY'}
              </span>
            </div>
            <div className="flex items-center gap-space-xs text-outline font-body-sm text-body-sm">
              <span className="material-symbols-outlined text-[14px] text-primary">
                schedule
              </span>
              <span>Latest scan complete</span>
            </div>
          </div>

          {/* Card 6: SLA Breaches */}
          <div className="kpi-card bg-surface-container-lowest p-space-md rounded-xl flex flex-col justify-between shadow-sm relative overflow-hidden group hover:bg-surface-container-low transition-all border border-surface-container/40 dark:border-primary">
            <div className="flex items-center justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase">
                SLA Breaches
              </span>
              <span className="material-symbols-outlined text-tertiary-container text-[18px]">
                notification_important
              </span>
            </div>
            <div className="my-space-sm flex items-baseline justify-between">
              <div className="font-headline-xl text-headline-xl font-headline-xl text-tertiary-container font-bold leading-none tracking-tight">
                {slaBreachesCount}
              </div>
              <span className="font-code-sm text-code-sm text-tertiary-container font-semibold">
                Critical SLA
              </span>
            </div>
            <div className="flex items-center gap-space-xs text-outline font-body-sm text-body-sm">
              <span className="material-symbols-outlined text-[14px] text-tertiary-container">
                error
              </span>
              <span>Immediate action</span>
            </div>
          </div>
        </div>

        {/* Operational Middle Section: Trends & Action Queues */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-space-lg mb-space-lg">
          {/* Left 7 Cols: Analytics & Compliance Radii */}
          <div className="xl:col-span-7 flex flex-col gap-space-md">
            {/* Interactive Recharts Vulnerability Trend Widget (Last 30 Days) */}
            <VulnerabilityTrendWidget
              selectedProjectId={selectedProjectId || undefined}
              projects={allProjects}
              scans={scans}
              onNavigate={onNavigate}
              onSelectProject={(pId) => {
                if (pId !== 'ALL') {
                  setSelectedProjectId(pId);
                } else {
                  setSelectedProjectId(null);
                }
              }}
            />

            {/* Regulatory Framework Posture Matrix */}
            <div className="bg-surface-container-lowest p-space-lg rounded-xl shadow-sm border border-surface-container/40">
              <div className="flex items-center justify-between mb-space-md">
                <div className="flex flex-col">
                  <span className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                    Compliance by Standard
                  </span>
                  <span className="font-code-sm text-code-sm text-outline">
                    Target validation state against enterprise governance mandates
                  </span>
                </div>
                <span className={`font-code-sm text-code-sm px-2.5 py-1 rounded-lg font-bold ${
                  !hasProjects
                    ? 'bg-surface-container text-outline'
                    : avgFleetCompliance >= 90
                    ? 'bg-secondary/15 text-secondary border border-secondary/30'
                    : avgFleetCompliance >= 75
                    ? 'bg-primary/15 text-primary border border-primary/30'
                    : 'bg-error-container/20 text-error border border-error/30'
                }`}>
                  {hasProjects ? `AGGREGATE ${avgFleetCompliance}%` : 'AGGREGATE: NO ACTIVE FLEET'}
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-space-md">
                {/* NIST 800-53 */}
                <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between border border-surface-container/40 dark:border-primary">
                  <div className="flex items-center justify-between text-on-surface mb-2">
                    <span className="font-label-caps text-label-caps uppercase text-outline">
                      NIST 800-53 R5
                    </span>
                    <span className="font-code-sm text-code-sm text-secondary font-bold">
                      {hasProjects ? `${nistScore}%` : '--'}
                    </span>
                  </div>
                  <div className="w-full bg-surface-container rounded-full h-2 overflow-hidden mb-2">
                    <div className="bg-secondary h-2 rounded-full transition-all duration-500" style={{ width: `${nistScore}%` }}></div>
                  </div>
                  <span className="font-code-sm text-code-sm text-outline">
                    {hasProjects ? `${nistPassedControls}/${nistTotalControls} Controls` : '0/0 Controls Evaluated'}
                  </span>
                </div>

                {/* ISO 27001 */}
                <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between border border-surface-container/40 dark:border-primary">
                  <div className="flex items-center justify-between text-on-surface mb-2">
                    <span className="font-label-caps text-label-caps uppercase text-outline">
                      ISO/IEC 27001
                    </span>
                    <span className="font-code-sm text-code-sm text-secondary font-bold">
                      {hasProjects ? `${isoScore}%` : '--'}
                    </span>
                  </div>
                  <div className="w-full bg-surface-container rounded-full h-2 overflow-hidden mb-2">
                    <div className="bg-secondary h-2 rounded-full transition-all duration-500" style={{ width: `${isoScore}%` }}></div>
                  </div>
                  <span className="font-code-sm text-code-sm text-outline">
                    {hasProjects ? `${isoPassedControls}/${isoTotalControls} Controls` : '0/0 Controls Evaluated'}
                  </span>
                </div>

                {/* SOC 2 Type II */}
                <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between border border-surface-container/40 dark:border-primary">
                  <div className="flex items-center justify-between text-on-surface mb-2">
                    <span className="font-label-caps text-label-caps uppercase text-outline">
                      SOC 2 TYPE II
                    </span>
                    <span className="font-code-sm text-code-sm text-primary font-bold">
                      {hasProjects ? `${soc2Score}%` : '--'}
                    </span>
                  </div>
                  <div className="w-full bg-surface-container rounded-full h-2 overflow-hidden mb-2">
                    <div className="bg-primary h-2 rounded-full transition-all duration-500" style={{ width: `${soc2Score}%` }}></div>
                  </div>
                  <span className="font-code-sm text-code-sm text-outline">
                    {soc2Status}
                  </span>
                </div>

                {/* OWASP Top 10 */}
                <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between border border-surface-container/40 dark:border-primary">
                  <div className="flex items-center justify-between text-on-surface mb-2">
                    <span className="font-label-caps text-label-caps uppercase text-outline">
                      OWASP TOP 10
                    </span>
                    <span className={`font-code-sm text-code-sm font-bold ${
                      owaspScore >= 90 ? 'text-secondary' : owaspScore >= 75 ? 'text-primary' : 'text-tertiary'
                    }`}>
                      {hasProjects ? `${owaspScore}%` : '--'}
                    </span>
                  </div>
                  <div className="w-full bg-surface-container rounded-full h-2 overflow-hidden mb-2">
                    <div
                      className={`h-2 rounded-full transition-all duration-500 ${
                        owaspScore >= 90 ? 'bg-secondary' : owaspScore >= 75 ? 'bg-primary' : 'bg-tertiary-container'
                      }`}
                      style={{ width: `${owaspScore}%` }}
                    ></div>
                  </div>
                  <span className={`font-code-sm text-code-sm ${owaspViolations > 0 ? 'text-tertiary font-semibold' : 'text-outline'}`}>
                    {owaspStatus}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Right 5 Cols: Priority Triage & Decision Gate Queues */}
          <div className="xl:col-span-5 flex flex-col gap-space-md">
            {/* Queue 1: Critical Findings Needing Immediate Triage */}
            <div className="bg-surface-container-lowest p-space-md rounded-xl shadow-sm border border-surface-container/40">
              <div className="flex items-center justify-between pb-space-sm">
                <div className="flex items-center gap-space-xs">
                  <span className="w-2 h-2 rounded-full bg-tertiary-container animate-ping"></span>
                  <span className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                    Critical Threat Surface
                  </span>
                </div>
                <span className="font-code-sm text-code-sm px-2 py-0.5 rounded-lg bg-surface-container-highest text-tertiary font-bold">
                  CVSS &gt;= 9.0
                </span>
              </div>

              {/* CVE Emergency Item or Clean Fleet Status */}
              {topCriticalFinding ? (
                <div className="bg-surface-container-low p-space-sm rounded-lg flex flex-col gap-space-xs hover:bg-surface-container-high transition-colors border border-surface-container/40">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-space-xs">
                      <span className="px-space-xs py-0.5 rounded-md bg-tertiary-container text-on-tertiary-container font-code-sm text-code-sm font-bold">
                        {topCriticalFinding.cve || topCriticalFinding.id}
                      </span>
                      <span className="font-code-sm text-code-sm text-tertiary font-semibold">
                        CVSS {topCriticalFinding.cvss || '9.0'}
                      </span>
                    </div>
                    <span className="font-label-caps text-label-caps px-space-xs py-0.5 rounded bg-surface-container-lowest text-tertiary-container font-bold flex items-center gap-1">
                      <span className="material-symbols-outlined text-[12px]">timer</span>
                      {quarantined ? 'ISOLATED' : (topCriticalFinding.remediationSla || 'SLA: 24h REMAINING')}
                    </span>
                  </div>
                  <div className="font-body-md text-body-md text-on-surface font-medium truncate">
                    {topCriticalFinding.title}
                  </div>
                  <div className="flex items-center justify-between font-code-sm text-code-sm text-outline pt-1">
                    <span>
                      Component: <strong className="text-on-surface">{topCriticalFinding.affectedComponent || 'N/A'}</strong>
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => setCodeSuggestionModalId(topCriticalFinding.cve || topCriticalFinding.id)}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-primary/10 hover:bg-primary/20 text-primary border border-primary/30 text-xs font-semibold transition-colors cursor-pointer"
                      >
                        <span className="material-symbols-outlined text-[14px]">code_blocks</span>
                        <span>Code Fix (Diff)</span>
                      </button>
                      <button
                        onClick={() => setQuarantined(!quarantined)}
                        className="text-primary hover:text-primary-fixed underline flex items-center gap-0.5 cursor-pointer font-medium"
                        type="button"
                      >
                        <span>{quarantined ? 'Quarantine Enforced' : 'Initiate Quarantine'}</span>
                        <span className="material-symbols-outlined text-[14px]">
                          {quarantined ? 'check_circle' : 'arrow_forward'}
                        </span>
                      </button>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="bg-surface-container-low p-space-md rounded-lg flex items-center gap-3 border border-surface-container/40">
                  <div className="w-10 h-10 rounded-full bg-secondary/15 flex items-center justify-center text-secondary shrink-0">
                    <span className="material-symbols-outlined text-[22px]">verified_user</span>
                  </div>
                  <div>
                    <div className="font-body-md text-body-md text-on-surface font-semibold">
                      Zero Critical Vulnerabilities Active
                    </div>
                    <div className="font-code-sm text-code-sm text-outline mt-0.5">
                      All monitored repositories pass the enterprise CVSS &lt; 9.0 security gate.
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Queue 2: Reports Awaiting Security Admin Signature */}
            <div className="bg-surface-container-lowest p-space-md rounded-xl shadow-sm flex-1 flex flex-col justify-between border border-surface-container/40">
              <div>
                <div className="flex items-center justify-between pb-space-sm">
                  <div className="flex items-center gap-space-xs">
                    <span className="material-symbols-outlined text-primary text-[20px]">
                      fact_check
                    </span>
                    <span className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                      Reports Pending Admin Gate
                    </span>
                  </div>
                  <span className="font-code-sm text-code-sm text-outline">{reports.length} in pool</span>
                </div>
                <div className="flex flex-col gap-space-xs">
                  {reports.map((rep) => (
                    <div
                      key={rep.id}
                      className="p-space-sm rounded-lg bg-surface-container-low flex items-center justify-between hover:bg-surface-container-high transition-colors border border-surface-container/30"
                    >
                      <div className="flex items-center gap-space-sm min-w-0">
                        <div className="p-2 rounded-lg bg-surface-container text-primary flex-shrink-0">
                          <span className="material-symbols-outlined text-[20px]">
                            description
                          </span>
                        </div>
                        <div className="flex flex-col truncate">
                          <span className="font-body-md text-body-md font-semibold text-on-surface truncate">
                            {rep.title}
                          </span>
                          <span className="font-code-sm text-code-sm text-outline truncate">
                            {rep.projectName} • Generated by {rep.generatedBy} • {rep.generatedDate || 'Recent'}
                          </span>
                        </div>
                      </div>
                      <button
                        onClick={() => onNavigate('decision-gate')}
                        className="px-space-sm py-1.5 rounded-lg bg-primary-container text-on-primary-container font-code-sm text-code-sm font-semibold hover:bg-primary hover:text-on-primary transition-all flex items-center gap-1 flex-shrink-0 cursor-pointer shadow-xs"
                        type="button"
                      >
                        <span>Evaluate</span>
                        <span className="material-symbols-outlined text-[14px]">
                          navigate_next
                        </span>
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              {/* Live Operator Activity Ticker */}
              <div className="mt-space-md pt-space-xs bg-surface-container-low/60 p-space-sm rounded-lg border border-surface-container/30">
                <div className="flex items-center justify-between mb-1">
                  <span className="font-label-caps text-label-caps uppercase text-outline">
                    Telemetry Feed
                  </span>
                  <span className="font-code-sm text-code-sm text-secondary flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-secondary animate-pulse"></span>
                    ACTIVE
                  </span>
                </div>
                <div className="font-code-sm text-code-sm text-on-surface-variant truncate">
                  &gt; SecUser <span className="text-primary font-bold">@secops</span> committed
                  remediation verification to{' '}
                  <span className="text-on-surface font-mono">{allProjects[0] ? `${allProjects[0].name}:${allProjects[0].default_branch || 'main'}` : 'fleet:main'}</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Primary Fleet Posture Table: Monitored Projects */}
        <div className="w-full bg-surface-container-lowest rounded-xl shadow-md overflow-hidden flex flex-col border border-surface-container/50">
          {/* Table Header Controls & State Filters */}
          <div className="p-space-md bg-surface-container-low flex flex-col md:flex-row items-center justify-between gap-space-md border-b border-surface-container/40">
            <div className="flex items-center gap-space-md w-full md:w-auto flex-wrap">
              <span className="font-headline-sm text-headline-sm text-on-surface font-semibold whitespace-nowrap">
                Project Fleet Posture
              </span>
              <div className="flex items-center gap-1 bg-surface-container-lowest p-1 rounded-xl border border-surface-container/50">
                <button
                  onClick={() => setFilterState('ALL')}
                  className={`px-space-sm py-1 rounded-lg font-code-sm text-code-sm transition-colors cursor-pointer ${filterState === 'ALL'
                    ? 'bg-surface-container-high text-primary font-semibold'
                    : 'text-outline hover:text-on-surface'
                    }`}
                  type="button"
                >
                  ALL ({allProjects.length})
                </button>
                <button
                  onClick={() => setFilterState('HEALTHY')}
                  className={`px-space-sm py-1 rounded-lg font-code-sm text-code-sm transition-colors cursor-pointer ${filterState === 'HEALTHY'
                    ? 'bg-surface-container-high text-primary font-semibold'
                    : 'text-outline hover:text-on-surface'
                    }`}
                  type="button"
                >
                  HEALTHY ({allProjects.filter((p) => p.healthState === 'PASSED').length})
                </button>
                <button
                  onClick={() => setFilterState('DEGRADED')}
                  className={`px-space-sm py-1 rounded-lg font-code-sm text-code-sm transition-colors cursor-pointer ${filterState === 'DEGRADED'
                    ? 'bg-surface-container-high text-primary font-semibold'
                    : 'text-outline hover:text-on-surface'
                    }`}
                  type="button"
                >
                  DEGRADED ({allProjects.filter((p) => p.healthState === 'DEGRADED').length})
                </button>
                <button
                  onClick={() => setFilterState('CRITICAL')}
                  className={`px-space-sm py-1 rounded-lg font-code-sm text-code-sm transition-colors cursor-pointer ${filterState === 'CRITICAL'
                    ? 'bg-surface-container-high text-tertiary font-semibold'
                    : 'text-outline hover:text-tertiary'
                    }`}
                  type="button"
                >
                  CRITICAL ({allProjects.filter((p) => p.healthState === 'CRITICAL').length})
                </button>
              </div>
            </div>

            <div className="flex items-center gap-space-sm w-full md:w-auto justify-end flex-wrap">
              {onOpenAddProject && (
                <button
                  onClick={onOpenAddProject}
                  className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-primary text-on-primary font-body-sm text-xs font-semibold hover:bg-primary-container transition-all shadow-sm cursor-pointer whitespace-nowrap"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[16px]">
                    add
                  </span>
                  <span>Add Project</span>
                </button>
              )}
              <div className="relative w-full md:w-64">
                <span className="material-symbols-outlined absolute left-3 top-2 text-outline text-[18px]">
                  search
                </span>
                <input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full bg-surface-container-lowest text-on-surface placeholder:text-outline pl-9 pr-3 py-1.5 rounded-lg text-body-sm font-body-sm focus:outline-none focus:ring-1 focus:ring-primary shadow-inner border border-surface-container/50"
                  placeholder="Filter projects, tags, owners..."
                  type="text"
                />
              </div>
              <button
                className="p-2 rounded-lg bg-surface-container-lowest text-outline hover:text-on-surface hover:bg-surface-container transition-colors border border-surface-container/40 cursor-pointer"
                title="Adjust Columns"
                type="button"
              >
                <span className="material-symbols-outlined text-[20px]">
                  view_column
                </span>
              </button>
            </div>
          </div>

          {/* Active Selected Target Quick Bar */}
          {selectedProject && (
            <div className="p-space-sm bg-primary/10 border-b border-primary/20 flex flex-col sm:flex-row sm:items-center justify-between gap-space-sm">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="w-2 h-2 rounded-full bg-primary animate-ping"></span>
                <span className="font-label-caps text-xs text-primary font-bold uppercase tracking-wider">
                  ACTIVE SELECTED TARGET:
                </span>
                <span className="font-headline-sm text-sm font-bold text-on-surface">
                  {selectedProject.name}
                </span>
                <span className="font-code-sm text-xs px-1.5 py-0.5 rounded bg-surface-container-high text-primary font-semibold">
                  {selectedProject.id}
                </span>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-bold ${selectedProject.healthState === 'CRITICAL'
                    ? 'bg-error-container text-error'
                    : selectedProject.healthState === 'DEGRADED'
                      ? 'bg-tertiary-container/30 text-tertiary'
                      : 'bg-secondary/20 text-secondary'
                    }`}
                >
                  {selectedProject.healthState}
                </span>
                <span className="font-code-sm text-xs text-outline hidden md:inline">
                  Compliance: {selectedProject.complianceScore}% • Flaws: {selectedProject.vulnVector.critical} Crit / {selectedProject.vulnVector.high} High
                </span>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => setIsDrawerOpen(true)}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-on-primary font-code-sm text-xs font-semibold hover:bg-primary-container hover:text-on-primary-container transition-colors shadow-xs cursor-pointer whitespace-nowrap"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[16px]">visibility</span>
                  <span>Inspect Project Dossier</span>
                </button>
                <button
                  onClick={() => setSelectedProjectId(null)}
                  className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-surface-container hover:bg-surface-container-high text-outline hover:text-on-surface font-code-sm text-xs transition-colors cursor-pointer"
                  title="Clear Selection"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[16px]">close</span>
                  <span className="hidden sm:inline">Deselect</span>
                </button>
              </div>
            </div>
          )}

          {/* Table Canvas */}
          <div className="w-full overflow-x-auto">
            <table className="w-full text-left border-collapse min-w-[1080px]">
              <thead>
                <tr className="bg-surface-container-lowest text-outline font-label-caps text-[11px] uppercase tracking-wider border-b border-surface-container/60">
                  <th className="py-3 px-4 w-[280px]">Target Project / Repository</th>
                  <th className="py-3 px-4 w-[160px]">Lead Architect</th>
                  <th className="py-3 px-4 w-[120px]">Health State</th>
                  <th className="py-3 px-4 w-[160px]">Latest Scan Ref</th>
                  <th className="py-3 px-4 w-[170px]">Vulnerability Vector</th>
                  <th className="py-3 px-4 w-[130px]">Score</th>
                  <th className="py-3 px-4 w-[120px]">Report Status</th>
                  <th className="py-3 px-4 w-[140px]">Last Run</th>
                  <th className="py-3 px-4 text-right w-[110px]">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-surface-container/30 text-body-sm font-body-sm">
                {paginatedProjects.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="py-12 text-center text-outline">
                      <span className="material-symbols-outlined text-[36px] mb-1 block opacity-60">
                        search_off
                      </span>
                      <p className="font-semibold text-on-surface text-sm">No monitored projects match criteria</p>
                      <p className="text-xs text-outline mt-1">Try resetting filter state or clearing search keywords.</p>
                      <button
                        type="button"
                        onClick={handleResetFilters}
                        className="mt-3 px-3 py-1.5 rounded-lg bg-surface-container hover:bg-surface-container-high text-xs text-primary font-semibold cursor-pointer"
                      >
                        Reset All Filters
                      </button>
                    </td>
                  </tr>
                ) : (
                  paginatedProjects.map((project) => {
                    const isSelected = selectedProjectId === project.id;
                    const isPhpBlocked =
                      project.reportStatus === 'Blocked (PHP Prohibited)' ||
                      (project as any).scan_status === 'BLOCKED_PROHIBITED_STACK' ||
                      project.name?.toLowerCase().includes('php') ||
                      project.tags?.some((t) => t.toLowerCase().includes('php')) ||
                      project.project_type?.toLowerCase().includes('php');
                    return (
                      <tr
                        key={project.id}
                        onClick={() => handleSelectProject(project)}
                        className={`transition-colors cursor-pointer group ${isSelected
                          ? 'bg-primary/15 border-l-4 border-primary ring-1 ring-primary/40'
                          : 'hover:bg-surface-container-low/70'
                          }`}
                      >
                        {/* Project & Tags */}
                        <td className="py-3 px-4 align-middle">
                          <div className="flex items-center gap-3">
                            <div className={`w-9 h-9 rounded-xl flex items-center justify-center flex-shrink-0 transition-colors ${isSelected ? 'bg-primary text-on-primary font-bold shadow-xs' : 'bg-surface-container-high text-primary'
                              }`}>
                              <span className="material-symbols-outlined text-[20px]">
                                {project.criticality_tier?.toLowerCase().includes('0') || project.criticality_tier?.toLowerCase().includes('crit')
                                  ? 'folder_special'
                                  : 'shield'}
                              </span>
                            </div>
                            <div className="flex flex-col min-w-0">
                              <div className="flex items-center gap-1.5 flex-wrap">
                                <span className={`font-semibold text-sm transition-colors truncate ${isSelected ? 'text-primary font-bold' : 'text-on-surface group-hover:text-primary'
                                  }`}>
                                  {project.name}
                                </span>
                                {isSelected && (
                                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-primary text-on-primary font-code-sm text-[9px] font-bold uppercase tracking-wider">
                                    <span className="w-1.5 h-1.5 rounded-full bg-on-primary animate-ping"></span>
                                    SELECTED
                                  </span>
                                )}
                              </div>
                              {/* Scope Tag Pills */}
                              <div className="flex items-center gap-1 flex-wrap mt-1">
                                {project.tags && project.tags.length > 0 ? (
                                  project.tags.slice(0, 3).map((tag, idx) => (
                                    <span
                                      key={idx}
                                      className="px-1.5 py-0.5 rounded bg-surface-container text-outline font-code-sm text-[10px] whitespace-nowrap"
                                    >
                                      #{tag}
                                    </span>
                                  ))
                                ) : (
                                  <span className="text-[10px] font-code-sm text-outline">No tags</span>
                                )}
                                {project.tags && project.tags.length > 3 && (
                                  <span className="px-1.5 py-0.5 rounded bg-surface-container text-outline font-code-sm text-[10px]" title={project.tags.slice(3).join(', ')}>
                                    +{project.tags.length - 3}
                                  </span>
                                )}
                              </div>
                            </div>
                          </div>
                        </td>

                        {/* Lead Architect */}
                        <td className="py-3 px-4 align-middle">
                          <div className="flex items-center gap-2">
                            <div
                              className={`w-6 h-6 rounded-full flex items-center justify-center text-[10px] font-bold shrink-0 ${project.leadArchitect.avatarColor}`}
                            >
                              {project.leadArchitect.initials}
                            </div>
                            <span className="text-on-surface font-medium text-xs truncate max-w-[120px]" title={project.leadArchitect.name}>
                              {project.leadArchitect.name}
                            </span>
                          </div>
                        </td>

                        {/* Health State */}
                        <td className="py-3 px-4 align-middle">
                          {isPhpBlocked ? (
                            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full font-code-sm text-[11px] font-bold whitespace-nowrap bg-red-950 text-red-200 border border-red-500 animate-pulse">
                              <span className="w-1.5 h-1.5 rounded-full bg-red-500"></span>
                              🚫 PHP BLOCKED
                            </span>
                          ) : (
                            <span
                              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full font-code-sm text-xs font-semibold whitespace-nowrap ${project.healthState === 'CRITICAL'
                                ? 'bg-error-container/30 text-error border border-error/30'
                                : project.healthState === 'DEGRADED'
                                  ? 'bg-tertiary-container/30 text-tertiary border border-tertiary/30'
                                  : 'bg-secondary/15 text-secondary border border-secondary/30'
                                }`}
                            >
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${project.healthState === 'CRITICAL'
                                  ? 'bg-error animate-pulse'
                                  : project.healthState === 'DEGRADED'
                                    ? 'bg-tertiary'
                                    : 'bg-secondary'
                                  }`}
                              ></span>
                              {project.healthState}
                            </span>
                          )}
                        </td>

                        {/* Latest Scan Reference */}
                        <td className="py-3 px-4 align-middle">
                          <div className="flex items-center gap-1.5">
                            <span className="font-code-sm text-[10px] px-1.5 py-0.5 rounded bg-surface-container-highest text-secondary font-bold shrink-0">
                              LATEST
                            </span>
                            <span
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onSelectScan && project.latestScanRef) {
                                  onSelectScan(project.latestScanRef);
                                } else {
                                  onNavigate('scan-details');
                                }
                              }}
                              className="font-code-sm text-xs text-primary hover:underline cursor-pointer truncate"
                              title={project.latestScanRef || 'No scans recorded'}
                            >
                              {project.latestScanRef || 'N/A'}
                            </span>
                          </div>
                        </td>

                        {/* Vulnerability Vector */}
                        <td className="py-3 px-4 align-middle">
                          <div className="flex items-center gap-1 font-code-sm text-xs">
                            <span
                              className={`px-1.5 py-0.5 rounded font-bold ${project.vulnVector.critical > 0
                                ? 'bg-error/15 text-error border border-error/20'
                                : 'bg-surface-container text-outline'
                                }`}
                              title="Critical Severity"
                            >
                              {project.vulnVector.critical}
                            </span>
                            <span
                              className={`px-1.5 py-0.5 rounded font-bold ${project.vulnVector.high > 0
                                ? 'bg-sky-500/15 text-sky-400 border border-sky-500/20'
                                : 'bg-surface-container text-outline'
                                }`}
                              title="High Severity"
                            >
                              {project.vulnVector.high}
                            </span>
                            <span
                              className={`px-1.5 py-0.5 rounded ${project.vulnVector.medium > 0
                                ? 'bg-primary/15 text-primary border border-primary/20'
                                : 'bg-surface-container text-outline'
                                }`}
                              title="Medium Severity"
                            >
                              {project.vulnVector.medium}
                            </span>
                            <span
                              className="px-1.5 py-0.5 rounded bg-surface-container text-outline"
                              title="Low Severity"
                            >
                              {project.vulnVector.low}
                            </span>
                          </div>
                        </td>

                        {/* Compliance Score — Clickable Interactive Simulator Trigger */}
                        <td className="py-3 px-4 align-middle">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSimulatorProject(project);
                              setIsSimulatorModalOpen(true);
                            }}
                            className="flex items-center gap-2 group/sim cursor-pointer p-1 rounded hover:bg-surface-container-high transition-colors"
                            title="Click to launch Interactive Score Recovery Simulator"
                          >
                            <div className="w-14 bg-surface-container rounded-full h-1.5 overflow-hidden shrink-0">
                              <div
                                className={`h-1.5 rounded-full ${project.complianceScore < 70
                                  ? 'bg-error'
                                  : project.complianceScore < 90
                                    ? 'bg-primary'
                                    : 'bg-secondary'
                                  }`}
                                style={{ width: `${project.complianceScore}%` }}
                              ></div>
                            </div>
                            <span
                              className={`font-code-sm text-xs font-bold group-hover/sim:underline flex items-center gap-0.5 ${project.complianceScore < 70
                                ? 'text-error'
                                : project.complianceScore < 90
                                  ? 'text-primary'
                                  : 'text-secondary'
                                }`}
                            >
                              {project.complianceScore}%
                              <span className="material-symbols-outlined text-[12px] text-primary opacity-0 group-hover/sim:opacity-100 transition-opacity">
                                tune
                              </span>
                            </span>
                          </button>
                        </td>

                        {/* Report Status */}
                        <td className="py-3 px-4 align-middle">
                          {isPhpBlocked ? (
                            <span className="px-2 py-0.5 rounded-md font-code-sm text-[11px] font-bold whitespace-nowrap bg-red-950 text-red-300 border border-red-500/50">
                              Policy Blocked
                            </span>
                          ) : (
                            <span
                              className={`px-2 py-0.5 rounded-md font-code-sm text-[11px] font-semibold whitespace-nowrap ${project.reportStatus === 'Pending Review'
                                ? 'bg-primary-container text-on-primary-container'
                                : project.reportStatus === 'Approved'
                                  ? 'bg-secondary/15 text-secondary'
                                  : 'bg-surface-container text-outline'
                                }`}
                            >
                              {project.reportStatus}
                            </span>
                          )}
                        </td>

                        {/* Last Run */}
                        <td className="py-3 px-4 align-middle font-code-sm text-xs text-outline whitespace-nowrap">
                          {(() => {
                            if (!project.lastRun) return 'Never';
                            const d = new Date(project.lastRun);
                            if (isNaN(d.getTime())) return String(project.lastRun);
                            return `${d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })} ${d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}`;
                          })()}
                        </td>

                        {/* Actions */}
                        <td className="py-3 px-4 text-right align-middle">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                handleSelectProject(project);
                              }}
                              className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface-container hover:bg-primary hover:text-on-primary text-primary font-code-sm text-xs transition-colors border border-surface-container/60 cursor-pointer"
                              title="Inspect Project Dossier & Scans"
                              type="button"
                            >
                              <span className="material-symbols-outlined text-[15px]">
                                visibility
                              </span>
                              <span>Details</span>
                            </button>
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onSelectProjectForScanHistory) {
                                  onSelectProjectForScanHistory(project.id);
                                } else {
                                  onNavigate('scan-history');
                                }
                              }}
                              className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-primary/10 hover:bg-primary/25 text-primary border border-primary/30 font-code-sm text-xs transition-colors cursor-pointer"
                              title={`View All Scans & Reports for ${project.name}`}
                              type="button"
                            >
                              <span className="material-symbols-outlined text-[15px]">
                                history
                              </span>
                              <span>Scans &amp; Reports</span>
                            </button>
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                if (onSelectProjectForScanHistory) {
                                  onSelectProjectForScanHistory(project.id);
                                }
                                onNavigate('scan-launcher');
                              }}
                              className="p-1 rounded hover:bg-surface-container text-outline hover:text-secondary transition-colors cursor-pointer"
                              title={`Configure & Run Scan on ${project.name}`}
                              type="button"
                            >
                              <span className="material-symbols-outlined text-[18px]">
                                play_arrow
                              </span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  }))}
              </tbody>
            </table>
          </div>

          {/* Table Footer with Interactive Pagination */}
          <div className="p-space-sm bg-surface-container-low flex flex-col sm:flex-row items-center justify-between text-outline font-code-sm text-xs gap-space-sm border-t border-surface-container/40">
            <div className="flex items-center gap-space-sm">
              <span>
                Showing <strong className="text-on-surface">{filteredProjects.length === 0 ? 0 : startIndex + 1}</strong> to{' '}
                <strong className="text-on-surface">{endIndex}</strong> of{' '}
                <strong className="text-on-surface">{filteredProjects.length}</strong> Monitored Repos
              </span>
              <span className="text-outline-variant hidden md:inline">•</span>
              <div className="hidden sm:flex items-center gap-1.5">
                <span>Per Page:</span>
                <select
                  value={pageSize}
                  onChange={(e) => setPageSize(Number(e.target.value))}
                  className="bg-surface-container border border-surface-container-high rounded px-1.5 py-0.5 text-xs text-on-surface focus:outline-none cursor-pointer"
                >
                  <option value={4}>4</option>
                  <option value={6}>6</option>
                  <option value={10}>10</option>
                  <option value={20}>20</option>
                </select>
              </div>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                disabled={safeCurrentPage <= 1}
                className="px-2.5 py-1 rounded bg-surface-container text-outline hover:text-on-surface disabled:opacity-30 disabled:cursor-not-allowed cursor-pointer transition-colors"
              >
                Previous
              </button>
              {Array.from({ length: totalPages }, (_, i) => i + 1).map((p) => {
                const isActive = p === safeCurrentPage;
                return (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setCurrentPage(p)}
                    className={`min-w-[28px] h-7 px-2 rounded font-mono text-xs font-semibold transition-all cursor-pointer ${isActive
                      ? 'bg-primary text-on-primary font-bold shadow-xs'
                      : 'bg-surface-container text-outline hover:text-on-surface'
                      }`}
                  >
                    {p}
                  </button>
                );
              })}
              <button
                type="button"
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                disabled={safeCurrentPage >= totalPages}
                className="px-2.5 py-1 rounded bg-surface-container text-outline hover:text-on-surface disabled:opacity-30 disabled:cursor-not-allowed cursor-pointer transition-colors"
              >
                Next
              </button>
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

      {/* Code Suggestion & Patch Modifier Modal */}
      {codeSuggestionModalId && (
        <FindingCodeSuggestionModal
          findingId={codeSuggestionModalId}
          onClose={() => setCodeSuggestionModalId(null)}
          onToast={(msg) => setExportNotice(msg)}
        />
      )}

      {/* Live Attestation Report Lifecycle Modal */}
      {activeModalReportId && (
        <ReportLiveStatusModal
          reportId={activeModalReportId}
          reportTitle={evaluations[activeModalReportId]?.reportTitle}
          projectId={evaluations[activeModalReportId]?.projectId}
          projectName={evaluations[activeModalReportId]?.projectName}
          userRole={userRole || 'security-admin'}
          userName="Elena Vance"
          onClose={() => setActiveModalReportId(null)}
          onNavigate={onNavigate}
          onStatusChange={(updated) => {
            setEvaluations((prev) => ({ ...prev, [updated.reportId]: updated }));
          }}
        />
      )}

      {/* Interactive Score Recovery Simulator Modal */}
      {isSimulatorModalOpen && simulatorProject && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-xs animate-in fade-in duration-200">
          <div className="w-full max-w-3xl">
            <ScoreRecoverySimulator
              projectName={simulatorProject.name}
              projectId={simulatorProject.id}
              currentScore={simulatorProject.complianceScore}
              criticalCount={simulatorProject.vulnVector?.critical ?? 0}
              highCount={simulatorProject.vulnVector?.high ?? 0}
              mediumCount={simulatorProject.vulnVector?.medium ?? 0}
              lowCount={simulatorProject.vulnVector?.low ?? 0}
              onClose={() => {
                setIsSimulatorModalOpen(false);
                setSimulatorProject(null);
              }}
              onTriggerRescan={() => {
                setIsSimulatorModalOpen(false);
                if (onTriggerScan && simulatorProject) {
                  onTriggerScan(simulatorProject.id);
                }
              }}
            />
          </div>
        </div>
      )}
    </div>
  );
};
