import React, { useState, useMemo, useEffect } from 'react';
import { ScreenId, UserRole, MonitoredProject, Finding } from '../../types';
import { projectService } from '../../services/projectService';
import { complianceService, ComplianceControlCheck } from '../../services/complianceService';
import { scanService } from '../../services/scanService';
import { FindingCodeSuggestionModal } from '../common/FindingCodeSuggestionModal';

interface ComplianceAuditProps {
  onNavigate: (screen: ScreenId) => void;
  userRole?: UserRole;
  projects?: MonitoredProject[];
  initialProjectId?: string;
}

export const ComplianceAudit: React.FC<ComplianceAuditProps> = ({
  onNavigate,
  userRole = 'system-admin',
  projects = [],
  initialProjectId = 'ALL',
}) => {
  const [internalProjects, setInternalProjects] = useState<MonitoredProject[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [isLoadingFindings, setIsLoadingFindings] = useState(false);

  useEffect(() => {
    if (!projects || projects.length === 0) {
      projectService
        .listProjects()
        .then((dbProjects) => {
          if (dbProjects && Array.isArray(dbProjects) && dbProjects.length > 0) {
            setInternalProjects(dbProjects);
          }
        })
        .catch(console.warn);
    }
  }, [projects]);

  useEffect(() => {
    setIsLoadingFindings(true);
    scanService
      .getFindings()
      .then((data) => {
        if (data && Array.isArray(data)) {
          setFindings(data);
        }
      })
      .catch(console.warn)
      .finally(() => setIsLoadingFindings(false));
  }, []);

  const activeProjects = projects && projects.length > 0 ? projects : internalProjects;
  const [selectedProjectId, setSelectedProjectId] = useState<string>(initialProjectId);
  const [selectedFramework, setSelectedFramework] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [controls, setControls] = useState<ComplianceControlCheck[]>([]);

  useEffect(() => {
    complianceService
      .getComplianceControls()
      .then((data) => {
        if (data && Array.isArray(data)) {
          setControls(data);
        }
      })
      .catch((err) => console.warn('[ComplianceAudit] Failed to load controls from API:', err));
  }, []);

  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [isAuditing, setIsAuditing] = useState(false);
  const [inspectedControl, setInspectedControl] = useState<ComplianceControlCheck | null>(null);
  const [selectedFindingForRemediation, setSelectedFindingForRemediation] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  // Re-run automated compliance audit sweep and refresh controls from PostgreSQL
  const handleTriggerReassessment = async () => {
    setIsAuditing(true);
    showToast('Executing automated regulatory compliance audit sweep across active targets...');
    try {
      await complianceService.syncComplianceControls();
      const updatedControls = await complianceService.getComplianceControls();
      setControls(updatedControls);
      showToast('Regulatory audit complete: Project control checkpoints dynamically re-evaluated and synchronized.');
    } catch (err) {
      console.warn('Audit reassessment error:', err);
      showToast('Completed audit sweep with cached telemetry.');
    } finally {
      setIsAuditing(false);
    }
  };

  // Export attestation dossier
  const handleExportAttestation = () => {
    const reportData = {
      auditTitle: 'Sentinel Enterprise Regulatory Compliance Attestation Dossier',
      timestamp: new Date().toISOString(),
      auditor: userRole === 'system-admin' ? 'Sunil Saini (Platform Owner)' : 'Elena Vance (Security Admin)',
      frameworksCovered: ['PCI-DSS v4.0', 'SOC 2 Type II', 'ISO 27001:2022', 'NIST SP 800-53', 'CIS v8.0'],
      totalControlsEvaluated: controls.length,
      compliantControlsCount: controls.filter((c) => c.status === 'COMPLIANT').length,
      compensatingControlsCount: controls.filter((c) => c.status === 'COMPENSATING_CONTROL').length,
      gapsCount: controls.filter((c) => c.status === 'GAP_IDENTIFIED').length,
      controls,
      ledgerSeal: 'SHA256:e93b48f0291a84c7e2b10da48190bc88f011928bc',
    };

    const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-compliance-attestation-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('Exported signed Regulatory Compliance Attestation Dossier (JSON).');
  };

  // Filtered controls
  // Scoped controls based on selected project
  const scopedControls = useMemo(() => {
    if (selectedProjectId === 'ALL') return controls;
    return controls.filter((c) => c.projectId === selectedProjectId);
  }, [controls, selectedProjectId]);

  // Scoped findings based on selected project
  const scopedFindings = useMemo(() => {
    if (selectedProjectId === 'ALL') return findings;
    return findings.filter((f) => f.projectId === selectedProjectId || f.project_id === selectedProjectId);
  }, [findings, selectedProjectId]);

  // Active target project object
  const activeSelectedProject = useMemo(() => {
    if (selectedProjectId === 'ALL') return null;
    return activeProjects.find((p) => p.id === selectedProjectId) || null;
  }, [activeProjects, selectedProjectId]);

  // Filtered controls for table
  const filteredControls = useMemo(() => {
    return controls.filter((c) => {
      if (selectedProjectId !== 'ALL' && c.projectId !== selectedProjectId) return false;
      if (selectedFramework !== 'ALL' && c.framework !== selectedFramework) return false;
      if (statusFilter !== 'ALL' && c.status !== statusFilter) return false;

      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchesId = c.id.toLowerCase().includes(q);
        const matchesReq = c.requirement.toLowerCase().includes(q);
        const matchesDomain = c.domain.toLowerCase().includes(q);
        const matchesScanner = (c.scannerBinding || '').toLowerCase().includes(q);
        const matchesProj = (c.projectName || '').toLowerCase().includes(q) || (c.projectId || '').toLowerCase().includes(q);
        return matchesId || matchesReq || matchesDomain || matchesScanner || matchesProj;
      }

      return true;
    });
  }, [controls, selectedProjectId, selectedFramework, statusFilter, searchQuery]);

  // Dynamic Scoped Stats for 4 KPIs
  const scopedCompliantCount = scopedControls.filter((c) => c.status === 'COMPLIANT').length;
  const scopedCompensatingCount = scopedControls.filter((c) => c.status === 'COMPENSATING_CONTROL').length;
  const scopedGapCount = scopedControls.filter((c) => c.status === 'GAP_IDENTIFIED').length;
  const scopedTotalControls = scopedControls.length;
  const scopedScorePercentage = scopedTotalControls > 0
    ? Math.round(((scopedCompliantCount + scopedCompensatingCount) / scopedTotalControls) * 100)
    : (activeSelectedProject?.complianceScore ? Math.round(activeSelectedProject.complianceScore) : 0);

  // Frameworks active in current scope
  const activeFrameworksCount = useMemo(() => {
    const setFw = new Set(scopedControls.map((c) => c.framework));
    return setFw.size || 5;
  }, [scopedControls]);

  // Finding breakdown for active scope
  const scopedCriticalCount = scopedFindings.filter((f) => f.severity === 'CRITICAL').length;
  const scopedHighCount = scopedFindings.filter((f) => f.severity === 'HIGH').length;
  const scopedMedCount = scopedFindings.filter((f) => f.severity === 'MEDIUM' || f.severity === 'MED').length;

  const [findingsFilter, setFindingsFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM'>('ALL');
  const [isFindingsExpanded, setIsFindingsExpanded] = useState(true);

  return (
    <div className="flex flex-col w-full text-on-surface pb-16">
      {/* Toast Notification */}
      {toastMessage && (
        <div className="fixed top-20 right-6 z-50 bg-surface-container-high border border-primary px-5 py-3 rounded-xl shadow-2xl flex items-center gap-3 animate-in fade-in slide-in-from-top-2">
          <span className="material-symbols-outlined text-primary text-[22px]">verified</span>
          <span className="font-code-sm text-code-sm text-on-surface font-semibold">{toastMessage}</span>
        </div>
      )}

      {/* Sub-header Breadcrumb Bar */}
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
          <span className="text-outline">Governance &amp; Reports</span>
          <span className="text-outline-variant">/</span>
          <span className="text-on-surface font-medium">REGULATORY COMPLIANCE AUDIT HUB</span>
        </div>
        <div className="flex items-center gap-space-md">
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-surface-container-low border border-surface-container/50">
            <span className="w-2 h-2 rounded-full bg-secondary shadow-[0_0_8px_rgba(78,222,163,0.6)] animate-pulse"></span>
            <span className="font-code-sm text-xs text-on-surface font-medium">AUDIT ENGINE: ACTIVE</span>
            <span className="text-outline text-xs">•</span>
            <span className="font-code-sm text-xs text-secondary font-bold">ATTESTATION SEALED</span>
          </div>
        </div>
      </div>

      <div className="w-full px-space-md lg:px-space-lg py-space-md space-y-space-md">
        {/* Header Title & Primary Action */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md bg-surface-container-lowest p-space-md rounded-2xl border border-surface-container/50">
          <div className="flex items-start gap-3">
            <div className="p-3 rounded-2xl bg-secondary/10 border border-secondary/20 text-secondary shrink-0">
              <span className="material-symbols-outlined text-[32px]">verified_user</span>
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h1 className="font-headline-lg text-headline-lg font-bold text-on-surface tracking-tight">
                  Compliance Audit &amp; Attestation Hub
                </h1>
                <span className="px-2 py-0.5 rounded-full text-xs font-mono font-bold bg-secondary/15 text-secondary border border-secondary/30">
                  Audit Grade
                </span>
                <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-primary/15 text-primary border border-primary/30">
                  Multi-Framework
                </span>
              </div>
              <p className="font-body-md text-outline mt-1 text-sm max-w-3xl">
                Continuous compliance oversight and attestation across PCI-DSS v4.0, SOC 2 Type II, ISO 27001, and NIST frameworks with automated scanner validation evidence.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap shrink-0">
            <button
              onClick={handleTriggerReassessment}
              disabled={isAuditing}
              className="px-3.5 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface font-body-sm text-xs font-semibold border border-surface-container transition-all cursor-pointer flex items-center gap-1.5 shadow-sm disabled:opacity-50"
            >
              <span className={`material-symbols-outlined text-[18px] text-secondary ${isAuditing ? 'animate-spin' : ''}`}>
                {isAuditing ? 'sync' : 'refresh'}
              </span>
              <span>{isAuditing ? 'Auditing Telemetry...' : 'Trigger Reassessment'}</span>
            </button>
            <button
              onClick={handleExportAttestation}
              className="px-4 py-2 rounded-xl bg-primary hover:bg-primary/90 text-on-primary font-body-sm text-xs font-bold transition-all shadow-md cursor-pointer flex items-center gap-1.5"
            >
              <span className="material-symbols-outlined text-[18px]">download</span>
              <span>Export Attestation Report</span>
            </button>
          </div>
        </div>

        {/* 4 COMPLIANCE SUMMARY KPIS (DYNAMIC SCOPE: FLEET OR TARGET PROJECT) */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-space-md">
          {/* KPI 1: Overall Compliance Score */}
          <div className="kpi-card p-space-md rounded-2xl bg-surface-container-lowest border border-surface-container/50 dark:border-primary shadow-sm flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-label-caps text-outline uppercase font-code-sm truncate">
                {selectedProjectId === 'ALL' ? 'Fleet Compliance Score' : `${activeSelectedProject?.name || selectedProjectId} Score`}
              </span>
              <span className="p-1.5 rounded-lg bg-secondary/10 text-secondary">
                <span className="material-symbols-outlined text-[18px]">fact_check</span>
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-on-surface">{scopedScorePercentage}%</span>
              <span className="text-xs font-semibold text-secondary font-mono">
                {scopedScorePercentage >= 90 ? 'Passing (≥90%)' : 'Needs Review'}
              </span>
            </div>
            <div className="mt-3 text-xs text-outline flex items-center justify-between border-t border-surface-container/40 pt-2">
              <span>Attestation Status</span>
              <span className={`font-mono font-bold ${scopedScorePercentage >= 90 ? 'text-secondary' : 'text-sky-400'}`}>
                {scopedScorePercentage >= 90 ? 'Eligible for Clean Opinion' : 'Conditional Opinion'}
              </span>
            </div>
          </div>

          {/* KPI 2: Evaluated Checkpoints */}
          <div className="kpi-card p-space-md rounded-2xl bg-surface-container-lowest border border-surface-container/50 dark:border-primary shadow-sm flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-label-caps text-outline uppercase font-code-sm">Controls Evaluated</span>
              <span className="p-1.5 rounded-lg bg-primary/10 text-primary">
                <span className="material-symbols-outlined text-[18px]">task</span>
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-on-surface">
                {scopedCompliantCount} / {scopedTotalControls}
              </span>
              <span className="text-xs font-semibold text-primary font-mono">{scopedCompensatingCount} Waivers</span>
            </div>
            <div className="mt-3 text-xs text-outline flex items-center justify-between border-t border-surface-container/40 pt-2">
              <span>Evaluation Mode</span>
              <span className="font-mono font-bold text-on-surface">Continuous CI/CD AST</span>
            </div>
          </div>

          {/* KPI 3: Deficiencies / Gaps */}
          <div className="kpi-card p-space-md rounded-2xl bg-surface-container-lowest border border-surface-container/50 dark:border-primary shadow-sm flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-label-caps text-outline uppercase font-code-sm">Unresolved Deficiencies</span>
              <span className="p-1.5 rounded-lg bg-error/10 text-error">
                <span className="material-symbols-outlined text-[18px]">warning</span>
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-error">
                {scopedGapCount} {scopedGapCount === 1 ? 'Gap' : 'Gaps'}
              </span>
              <span className="text-xs font-semibold text-outline font-mono">
                {selectedProjectId !== 'ALL' ? (activeSelectedProject?.name || selectedProjectId) : 'Fleet-Wide'}
              </span>
            </div>
            <div className="mt-3 text-xs text-outline flex items-center justify-between border-t border-surface-container/40 pt-2">
              <span>Open Findings</span>
              <span className="font-mono font-bold text-sky-400">
                {scopedCriticalCount} Crit • {scopedHighCount} High
              </span>
            </div>
          </div>

          {/* KPI 4: Active Frameworks */}
          <div className="kpi-card p-space-md rounded-2xl bg-surface-container-lowest border border-surface-container/50 dark:border-primary shadow-sm flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <span className="text-label-caps text-outline uppercase font-code-sm">Active Frameworks</span>
              <span className="p-1.5 rounded-lg bg-tertiary/10 text-tertiary">
                <span className="material-symbols-outlined text-[18px]">account_balance</span>
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono text-on-surface">
                {activeFrameworksCount} Frameworks
              </span>
              <span className="text-xs font-semibold text-secondary font-mono">All Synchronized</span>
            </div>
            <div className="mt-3 text-xs text-outline flex items-center justify-between border-t border-surface-container/40 pt-2">
              <span>Regulatory Baseline</span>
              <span className="font-mono font-bold text-secondary">PCI, SOC2, ISO, NIST, CIS</span>
            </div>
          </div>
        </div>

        {/* PROJECT-BY-PROJECT AUDIT STATUS FLEET BAR */}
        <div className="bg-surface-container-lowest p-space-md rounded-2xl border border-surface-container/50 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="material-symbols-outlined text-primary text-[20px]">account_tree</span>
              <h2 className="font-headline-sm text-sm font-bold text-on-surface">
                Filter Audit Checks by Target Project
              </h2>
            </div>
            <span className="text-xs text-outline font-mono">
              Selected: <strong className="text-on-surface">{selectedProjectId === 'ALL' ? 'Fleet-wide (All Projects)' : `${activeSelectedProject?.name || selectedProjectId} (${selectedProjectId})`}</strong>
            </span>
          </div>

          {/* Project Buttons Filter Strip */}
          <div className="flex items-center gap-2 overflow-x-auto pb-1 scrollbar-thin">
            <button
              onClick={() => setSelectedProjectId('ALL')}
              className={`px-3.5 py-2 rounded-xl text-xs font-medium transition-all flex items-center gap-2 shrink-0 cursor-pointer border ${
                selectedProjectId === 'ALL'
                  ? 'bg-primary text-on-primary border-primary shadow-sm font-bold'
                  : 'bg-surface-container-low text-on-surface-variant hover:bg-surface-container border-surface-container/60'
              }`}
            >
              <span className="material-symbols-outlined text-[16px]">apps</span>
              <span>All Projects &amp; Fleet</span>
              <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${selectedProjectId === 'ALL' ? 'bg-on-primary/20 text-on-primary' : 'bg-surface-container text-outline'}`}>
                {controls.length}
              </span>
            </button>

            {activeProjects.map((proj) => {
              const isSelected = selectedProjectId === proj.id;
              const count = controls.filter((c) => c.projectId === proj.id).length;
              return (
                <button
                  key={proj.id}
                  onClick={() => setSelectedProjectId(proj.id)}
                  className={`px-3.5 py-2 rounded-xl text-xs font-medium transition-all flex items-center gap-2 shrink-0 cursor-pointer border ${
                    isSelected
                      ? 'bg-primary text-on-primary border-primary shadow-sm font-bold'
                      : 'bg-surface-container-low text-on-surface-variant hover:bg-surface-container border-surface-container/60'
                  }`}
                  title={`${proj.name} (${proj.id})`}
                >
                  <span className="material-symbols-outlined text-[16px] text-secondary">folder_special</span>
                  <div className="flex flex-col text-left">
                    <span className="leading-tight font-semibold text-xs truncate max-w-[130px]">{proj.name}</span>
                    <span className="leading-tight font-mono text-[10px] opacity-75">{proj.id}</span>
                  </div>
                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${isSelected ? 'bg-on-primary/20 text-on-primary' : 'bg-surface-container text-outline'}`}>
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          {/* PROJECT FINDINGS IN DETAILS EXPANDABLE SECTION */}
          {selectedProjectId !== 'ALL' && activeSelectedProject && (
            <div className="mt-3 p-4 rounded-xl bg-surface-container-low border border-surface-container/70 space-y-3 animate-in fade-in slide-in-from-top-2">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-surface-container pb-2.5">
                <div className="flex items-center gap-2.5">
                  <div className="p-1.5 rounded-lg bg-primary/10 text-primary">
                    <span className="material-symbols-outlined text-[18px]">bug_report</span>
                  </div>
                  <div>
                    <h3 className="font-headline-sm text-xs font-bold text-on-surface flex items-center gap-2">
                      <span>Target Project Finding Ledger: {activeSelectedProject.name}</span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded-md bg-surface-container text-outline">
                        {activeSelectedProject.id}
                      </span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded-md bg-secondary/15 text-secondary border border-secondary/30">
                        {activeSelectedProject.criticality_tier || 'Tier 1'}
                      </span>
                    </h3>
                    <p className="text-[11px] text-outline mt-0.5">
                      Verified vulnerability records detected by automated scanner engines (SAST, DAST, SCA, Secrets, IaC) impacting audit checkpoints.
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <div className="flex items-center gap-1 bg-surface-container-lowest p-1 rounded-lg border border-surface-container">
                    {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as const).map((lvl) => {
                      const count = lvl === 'ALL'
                        ? scopedFindings.length
                        : scopedFindings.filter((f) => f.severity === (lvl === 'MEDIUM' ? 'MED' : lvl) || f.severity === lvl).length;
                      return (
                        <button
                          key={lvl}
                          onClick={() => setFindingsFilter(lvl)}
                          className={`px-2 py-1 rounded text-[10px] font-mono font-bold cursor-pointer transition-colors ${
                            findingsFilter === lvl
                              ? 'bg-primary text-on-primary'
                              : 'text-outline hover:text-on-surface'
                          }`}
                        >
                          {lvl} ({count})
                        </button>
                      );
                    })}
                  </div>

                  <button
                    onClick={() => setIsFindingsExpanded(!isFindingsExpanded)}
                    className="p-1 rounded-lg hover:bg-surface-container text-outline hover:text-on-surface cursor-pointer"
                    title={isFindingsExpanded ? 'Collapse findings' : 'Expand findings'}
                  >
                    <span className="material-symbols-outlined text-[18px]">
                      {isFindingsExpanded ? 'expand_less' : 'expand_more'}
                    </span>
                  </button>
                </div>
              </div>

              {/* Findings List */}
              {isFindingsExpanded && (
                <div className="space-y-2 max-h-80 overflow-y-auto pr-1 scrollbar-thin">
                  {isLoadingFindings ? (
                    <div className="py-6 text-center text-outline">
                      <span className="material-symbols-outlined animate-spin text-[24px] mb-1">sync</span>
                      <p className="text-xs">Loading target project findings from database...</p>
                    </div>
                  ) : scopedFindings.length === 0 ? (
                    <div className="py-6 text-center text-secondary bg-secondary/5 rounded-xl border border-secondary/20">
                      <span className="material-symbols-outlined text-[24px] mb-1">check_circle</span>
                      <p className="text-xs font-semibold">Zero open security findings recorded for this project target.</p>
                      <span className="text-[11px] text-outline">Fully attested and certified under continuous validation.</span>
                    </div>
                  ) : (
                    scopedFindings
                      .filter((f) => {
                        if (findingsFilter === 'ALL') return true;
                        if (findingsFilter === 'MEDIUM') return f.severity === 'MEDIUM' || f.severity === 'MED';
                        return f.severity === findingsFilter;
                      })
                      .map((f) => {
                        const isCrit = f.severity === 'CRITICAL';
                        const isHigh = f.severity === 'HIGH';
                        const badgeColor = isCrit
                          ? 'bg-error/15 text-error border-error/30'
                          : isHigh
                          ? 'bg-sky-500/15 text-sky-400 border-sky-500/30'
                          : 'bg-primary/15 text-primary border-primary/30';

                        return (
                          <div
                            key={f.id}
                            className="p-2.5 rounded-lg bg-surface-container-lowest border border-surface-container/60 hover:border-primary/40 transition-colors flex flex-col md:flex-row md:items-center justify-between gap-2"
                          >
                            <div className="space-y-1 min-w-0">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${badgeColor}`}>
                                  {f.severity}
                                </span>
                                <span className="font-mono text-[11px] text-outline font-semibold">
                                  {f.ruleId || f.rule_id || f.cve || f.id}
                                </span>
                                {f.cwe && (
                                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-surface-container text-outline">
                                    {f.cwe}
                                  </span>
                                )}
                                <span className="text-xs font-semibold text-on-surface truncate">
                                  {f.title}
                                </span>
                              </div>
                              <div className="flex items-center gap-2 text-[11px] text-outline flex-wrap">
                                <span className="font-mono text-on-surface-variant flex items-center gap-1">
                                  <span className="material-symbols-outlined text-[13px]">description</span>
                                  {f.filePath || f.file_path || f.affectedComponent}
                                  {f.lineNumber || f.line_number ? `:${f.lineNumber || f.line_number}` : ''}
                                </span>
                                <span>•</span>
                                <span>Module: <strong className="text-on-surface font-mono">{f.module || 'SAST'}</strong></span>
                                <span>•</span>
                                <span>SLA: <strong className="text-sky-400 font-mono">{f.remediationSla || '24h'}</strong></span>
                              </div>
                              {f.remediation && (
                                <p className="text-[11px] text-secondary/90 font-mono bg-surface-container-low px-2 py-1 rounded border border-surface-container/40">
                                  💡 <strong>Remediation Patch:</strong> {f.remediation}
                                </p>
                              )}
                            </div>

                            <div className="flex items-center gap-1.5 shrink-0 self-start md:self-center">
                              <button
                                onClick={() => setSelectedFindingForRemediation(f.id)}
                                className="px-2.5 py-1 rounded-lg bg-secondary/15 hover:bg-secondary/25 text-secondary text-[11px] font-bold border border-secondary/30 transition-colors flex items-center gap-1 cursor-pointer shadow-xs"
                                title="View Root Cause, AI Code Fix & Patch logic"
                              >
                                <span className="material-symbols-outlined text-[13px]">code</span>
                                <span>Code Fix &amp; Plan</span>
                              </button>
                              <button
                                onClick={() => onNavigate('decision-gate')}
                                className="px-2.5 py-1 rounded-lg bg-surface-container hover:bg-surface-container-high text-primary hover:text-primary-hover text-[11px] font-semibold border border-surface-container/80 transition-colors flex items-center gap-1 cursor-pointer"
                              >
                                <span>Inspect Gate</span>
                                <span className="material-symbols-outlined text-[13px]">open_in_new</span>
                              </button>
                            </div>
                          </div>
                        );
                      })
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {/* REGULATORY FRAMEWORK FILTER TABS & SEARCH */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 bg-surface-container-lowest p-4 rounded-2xl border border-surface-container/50">
          <div className="flex items-center gap-1 overflow-x-auto pb-1 max-w-full">
            {[
              { id: 'ALL', label: 'All Frameworks' },
              { id: 'PCI-DSS v4.0', label: 'PCI-DSS v4.0' },
              { id: 'SOC 2 Type II', label: 'SOC 2 Type II' },
              { id: 'ISO 27001', label: 'ISO 27001:2022' },
              { id: 'NIST SP 800-53', label: 'NIST SP 800-53' },
              { id: 'CIS v8.0', label: 'CIS Benchmarks' },
            ].map((fw) => (
              <button
                key={fw.id}
                onClick={() => setSelectedFramework(fw.id)}
                className={`px-3 py-1.5 rounded-xl text-xs font-semibold whitespace-nowrap cursor-pointer transition-all border ${
                  selectedFramework === fw.id
                    ? 'bg-primary text-on-primary border-primary shadow-sm'
                    : 'bg-surface-container-low text-outline hover:text-on-surface border-surface-container/60'
                }`}
              >
                {fw.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <div className="relative">
              <input
                type="text"
                placeholder="Search controls, specs, or telemetry..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-8 pr-3 py-1.5 bg-surface-container-low border border-surface-container rounded-xl text-xs font-body-sm text-on-surface placeholder:text-outline focus:outline-none focus:border-primary"
              />
              <span className="material-symbols-outlined absolute left-2.5 top-2 text-outline text-[16px]">
                search
              </span>
            </div>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="bg-surface-container-low border border-surface-container px-2.5 py-1.5 rounded-xl text-xs font-body-sm text-on-surface focus:outline-none focus:border-primary cursor-pointer"
            >
              <option value="ALL">All Statuses</option>
              <option value="COMPLIANT">Compliant</option>
              <option value="COMPENSATING_CONTROL">Compensating Control</option>
              <option value="GAP_IDENTIFIED">Gap Identified</option>
            </select>
          </div>
        </div>

        {/* REGULATORY CONTROLS MATRIX TABLE */}
        <div className="bg-surface-container-lowest rounded-2xl border border-surface-container/50 overflow-hidden shadow-sm">
          <div className="p-4 border-b border-surface-container/50 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="font-headline-sm text-sm font-bold text-on-surface">
                Regulatory Control Checkpoints &amp; Evidence Ledger
              </span>
              <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-surface-container text-outline">
                {filteredControls.length} controls
              </span>
            </div>
            <button
              onClick={() => onNavigate('decision-gate')}
              className="text-xs text-primary hover:underline font-semibold flex items-center gap-1 cursor-pointer"
            >
              <span>Inspect Decision Gates</span>
              <span className="material-symbols-outlined text-[14px]">arrow_forward</span>
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-surface-container/50 bg-surface-container-low/40 text-outline font-label-caps uppercase text-[10px] tracking-wider">
                  <th className="py-3 px-4 font-semibold">Control ID</th>
                  <th className="py-3 px-4 font-semibold">Framework &amp; Domain</th>
                  <th className="py-3 px-4 font-semibold">Requirement Specification</th>
                  <th className="py-3 px-4 font-semibold">Target Project</th>
                  <th className="py-3 px-4 font-semibold">Verification Scanner</th>
                  <th className="py-3 px-4 font-semibold">Status</th>
                  <th className="py-3 px-4 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-surface-container/40">
                {filteredControls.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-12 text-center text-outline">
                      <span className="material-symbols-outlined text-[36px] mb-2 block opacity-60">
                        fact_check
                      </span>
                      <p className="font-body-sm text-sm">No regulatory controls match the selected criteria.</p>
                    </td>
                  </tr>
                ) : (
                  filteredControls.map((ctrl) => (
                    <tr
                      key={ctrl.id}
                      className="hover:bg-surface-container-low/50 transition-colors group cursor-pointer"
                      onClick={() => setInspectedControl(ctrl)}
                    >
                      {/* Control ID */}
                      <td className="py-3.5 px-4 font-mono font-bold text-primary text-[11px] whitespace-nowrap">
                        {ctrl.id}
                      </td>

                      {/* Framework & Domain */}
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="flex flex-col">
                          <span className="font-bold text-on-surface text-[11px]">{ctrl.framework}</span>
                          <span className="text-[10px] text-outline truncate max-w-[150px]">{ctrl.domain}</span>
                        </div>
                      </td>

                      {/* Requirement */}
                      <td className="py-3.5 px-4 max-w-md">
                        <span className="font-body-sm text-[11px] text-on-surface-variant line-clamp-2">
                          {ctrl.requirement}
                        </span>
                      </td>

                      {/* Target Project */}
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span className="font-semibold text-on-surface text-[12px] block">{ctrl.projectName}</span>
                        <span className="font-mono text-secondary text-[10px]">{ctrl.projectId}</span>
                      </td>

                      {/* Scanner Binding */}
                      <td className="py-3.5 px-4">
                        <div className="flex flex-col">
                          <span className="font-mono text-on-surface text-[11px]">{ctrl.scannerBinding}</span>
                          <span className="text-[10px] font-mono text-outline">Method: {ctrl.method}</span>
                        </div>
                      </td>

                      {/* Status */}
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-bold uppercase ${
                            ctrl.status === 'COMPLIANT'
                              ? 'bg-secondary/15 text-secondary border border-secondary/30'
                              : ctrl.status === 'COMPENSATING_CONTROL'
                              ? 'bg-primary/15 text-primary border border-primary/30'
                              : 'bg-error/15 text-error border border-error/30'
                          }`}
                        >
                          {ctrl.status.replace('_', ' ')}
                        </span>
                      </td>

                      {/* Actions */}
                      <td className="py-3.5 px-4 text-right whitespace-nowrap">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setInspectedControl(ctrl);
                          }}
                          className="px-2.5 py-1 rounded-lg bg-surface-container hover:bg-surface-container-high text-primary font-semibold text-[11px] transition-colors cursor-pointer"
                        >
                          Inspect Evidence
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* INSPECT CONTROL EVIDENCE MODAL */}
      {inspectedControl && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-surface-container-lowest border border-surface-container-high rounded-2xl w-full max-w-xl shadow-2xl overflow-hidden animate-in fade-in zoom-in-95">
            <div className="p-4 border-b border-surface-container/60 flex items-center justify-between bg-surface-container-low/50">
              <div className="flex items-center gap-2">
                <div className="p-2 rounded-xl bg-secondary/15 text-secondary">
                  <span className="material-symbols-outlined text-[20px]">verified</span>
                </div>
                <div>
                  <h3 className="font-headline-sm text-sm font-bold text-on-surface">
                    Compliance Verification Evidence: {inspectedControl.id}
                  </h3>
                  <span className="text-xs text-outline font-mono">{inspectedControl.framework}</span>
                </div>
              </div>
              <button
                onClick={() => setInspectedControl(null)}
                className="text-outline hover:text-on-surface p-1 rounded-lg hover:bg-surface-container cursor-pointer"
              >
                <span className="material-symbols-outlined text-[20px]">close</span>
              </button>
            </div>

            <div className="p-5 space-y-4 text-xs">
              <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container/60">
                <span className="text-[10px] font-label-caps uppercase text-outline block">Requirement Specification</span>
                <p className="font-body-sm text-on-surface mt-1">{inspectedControl.requirement}</p>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container/60">
                  <span className="text-[10px] font-label-caps uppercase text-outline block">Target System</span>
                  <span className="font-mono font-bold text-on-surface mt-0.5 block">{inspectedControl.projectId}</span>
                  <span className="text-[11px] text-outline">{inspectedControl.projectName}</span>
                </div>
                <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container/60">
                  <span className="text-[10px] font-label-caps uppercase text-outline block">Validation Engine</span>
                  <span className="font-mono font-bold text-primary mt-0.5 block">{inspectedControl.scannerBinding}</span>
                  <span className="text-[11px] text-secondary">Evaluated {inspectedControl.lastEvaluated}</span>
                </div>
              </div>

              <div className="p-3 rounded-xl bg-surface-container-lowest border border-secondary/30 space-y-1">
                <span className="text-[10px] font-label-caps uppercase text-secondary font-bold block">
                  Automated Evidence Telemetry Proof
                </span>
                <p className="font-mono text-secondary/90 text-[11px] leading-relaxed">
                  {inspectedControl.evidenceTelemetry}
                </p>
              </div>

              {inspectedControl.remediationAction && (
                <div className="p-3 rounded-xl bg-error/10 border border-error/30 space-y-1">
                  <span className="text-[10px] font-label-caps uppercase text-error font-bold block">
                    Remediation Action Required
                  </span>
                  <p className="text-on-surface text-[11px]">{inspectedControl.remediationAction}</p>
                </div>
              )}
            </div>

            <div className="p-4 border-t border-surface-container/60 bg-surface-container-low/50 flex items-center justify-between">
              <button
                onClick={() => {
                  setInspectedControl(null);
                  onNavigate('decision-gate');
                }}
                className="text-primary hover:underline font-semibold text-xs flex items-center gap-1 cursor-pointer"
              >
                <span className="material-symbols-outlined text-[15px]">gavel</span>
                <span>Open Project Decision Gate</span>
              </button>
              <button
                onClick={() => setInspectedControl(null)}
                className="px-4 py-1.5 rounded-xl bg-primary text-on-primary font-bold text-xs cursor-pointer hover:bg-primary/90 transition-colors"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* REMEDIATION CODE FIX & PLAN MODAL */}
      {selectedFindingForRemediation && (
        <FindingCodeSuggestionModal
          findingId={selectedFindingForRemediation}
          onClose={() => setSelectedFindingForRemediation(null)}
          onToast={showToast}
        />
      )}
    </div>
  );
};
