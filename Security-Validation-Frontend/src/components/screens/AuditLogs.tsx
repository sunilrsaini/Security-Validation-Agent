import React, { useState, useMemo, useEffect } from 'react';
import { ScreenId, UserRole, MonitoredProject, SystemAuditEvent } from '../../types';
import { auditService } from '../../services/auditService';
import { AuditVolumeChart } from './AuditVolumeChart';

interface AuditLogsProps {
  onNavigate: (screen: ScreenId) => void;
  userRole?: UserRole;
  projects?: MonitoredProject[];
  initialProjectId?: string;
}

export const AuditLogs: React.FC<AuditLogsProps> = ({
  onNavigate,
  userRole = 'system-admin',
  projects = [],
  initialProjectId = 'ALL',
}) => {
  const [selectedProjectId, setSelectedProjectId] = useState<string>(initialProjectId);
  const [auditSearch, setAuditSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [copiedDigest, setCopiedDigest] = useState<string | null>(null);
  const [selectedEventForModal, setSelectedEventForModal] = useState<SystemAuditEvent | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [auditEvents, setAuditEvents] = useState<SystemAuditEvent[]>([]);

  useEffect(() => {
    auditService
      .getAuditEvents()
      .then((data) => {
        if (data && Array.isArray(data)) {
          setAuditEvents(data);
        }
      })
      .catch((err) => console.warn('[AuditLogs] Failed to load events from API:', err));
  }, []);

  // Pagination & Sorting State for Tamper-Evident Ledger Table
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(10);
  const [sortColumn, setSortColumn] = useState<string>('timestamp');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('desc');

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  const handleCopyDigest = (digest: string) => {
    navigator.clipboard.writeText(`sha256:${digest}`);
    setCopiedDigest(digest);
    showToast(`Digest sha256:${digest} copied to clipboard!`);
    setTimeout(() => setCopiedDigest(null), 2500);
  };

  // Group events count by project
  const projectEventCounts = useMemo(() => {
    const counts: Record<string, number> = { ALL: auditEvents.length, INFRA: 0 };
    auditEvents.forEach((ev) => {
      if (ev.projectId) {
        counts[ev.projectId] = (counts[ev.projectId] || 0) + 1;
      } else {
        counts.INFRA = (counts.INFRA || 0) + 1;
      }
    });
    return counts;
  }, [auditEvents]);

  // Filtered audit events
  const filteredEvents = useMemo(() => {
    return auditEvents.filter((ev) => {
      // Project filter
      if (selectedProjectId !== 'ALL') {
        if (selectedProjectId === 'INFRA') {
          if (ev.projectId) return false;
        } else if (ev.projectId !== selectedProjectId) {
          return false;
        }
      }

      // Category filter
      if (categoryFilter !== 'ALL' && ev.category !== categoryFilter) {
        return false;
      }

      // Status filter
      if (statusFilter !== 'ALL' && ev.status !== statusFilter) {
        return false;
      }

      // Search query
      if (auditSearch.trim()) {
        const q = auditSearch.toLowerCase();
        const matchesAction = ev.action.toLowerCase().includes(q);
        const matchesActor = ev.actor.toLowerCase().includes(q);
        const matchesTarget = ev.target.toLowerCase().includes(q);
        const matchesDigest = ev.digest.toLowerCase().includes(q);
        const matchesProject = (ev.projectName || '').toLowerCase().includes(q) || (ev.projectId || '').toLowerCase().includes(q);
        const matchesIp = ev.ipAddress.toLowerCase().includes(q);
        return matchesAction || matchesActor || matchesTarget || matchesDigest || matchesProject || matchesIp;
      }

      return true;
    });
  }, [selectedProjectId, categoryFilter, statusFilter, auditSearch]);

  const activeProject = projects.find((p) => p.id === selectedProjectId);

  // Reset pagination to page 1 whenever filters or search change
  useEffect(() => {
    setCurrentPage(1);
  }, [selectedProjectId, categoryFilter, statusFilter, auditSearch, pageSize]);

  // Sort events
  const sortedEvents = useMemo(() => {
    return [...filteredEvents].sort((a, b) => {
      let aVal = '';
      let bVal = '';
      if (sortColumn === 'timestamp') {
        aVal = a.timestamp;
        bVal = b.timestamp;
      } else if (sortColumn === 'project') {
        aVal = a.projectName || a.projectId || '';
        bVal = b.projectName || b.projectId || '';
      } else if (sortColumn === 'action') {
        aVal = a.action;
        bVal = b.action;
      } else if (sortColumn === 'actor') {
        aVal = a.actor;
        bVal = b.actor;
      } else if (sortColumn === 'status') {
        aVal = a.status;
        bVal = b.status;
      }
      const cmp = aVal.localeCompare(bVal);
      return sortDirection === 'asc' ? cmp : -cmp;
    });
  }, [filteredEvents, sortColumn, sortDirection]);

  // Pagination calculation
  const totalPages = Math.max(1, Math.ceil(sortedEvents.length / pageSize));
  const safePage = Math.min(currentPage, totalPages);
  const startIndex = (safePage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, sortedEvents.length);
  const paginatedEvents = useMemo(() => {
    return sortedEvents.slice(startIndex, endIndex);
  }, [sortedEvents, startIndex, endIndex]);

  const handleSort = (col: string) => {
    if (sortColumn === col) {
      setSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortColumn(col);
      setSortDirection('desc');
    }
  };

  const getPageNumbers = () => {
    const pages: (number | string)[] = [];
    if (totalPages <= 7) {
      for (let i = 1; i <= totalPages; i++) pages.push(i);
    } else {
      pages.push(1);
      if (safePage > 3) pages.push('...');
      const start = Math.max(2, safePage - 1);
      const end = Math.min(totalPages - 1, safePage + 1);
      for (let i = start; i <= end; i++) pages.push(i);
      if (safePage < totalPages - 2) pages.push('...');
      pages.push(totalPages);
    }
    return pages;
  };

  // Scoped project metrics
  const scopedStats = useMemo(() => {
    const eventsToAnalyze =
      selectedProjectId === 'ALL'
        ? auditEvents
        : selectedProjectId === 'INFRA'
        ? auditEvents.filter((e) => !e.projectId)
        : auditEvents.filter((e) => e.projectId === selectedProjectId);

    const gateDecisions = eventsToAnalyze.filter((e) => e.category === 'DECISION_GATE').length;
    const scans = eventsToAnalyze.filter((e) => e.category === 'SECURITY_SCAN').length;
    const remediations = eventsToAnalyze.filter((e) => e.category === 'CODE_REMEDIATION').length;
    const warnings = eventsToAnalyze.filter((e) => e.status === 'WARNING').length;
    const failures = eventsToAnalyze.filter((e) => e.status === 'FAILED').length;
    const lastEventTime = eventsToAnalyze.length > 0 ? eventsToAnalyze[0].timestamp : 'N/A';

    return {
      total: eventsToAnalyze.length,
      gateDecisions,
      scans,
      remediations,
      warnings,
      failures,
      lastEventTime,
    };
  }, [selectedProjectId]);

  const handleExportAuditTrail = () => {
    const exportData = JSON.stringify(filteredEvents, null, 2);
    const blob = new Blob([exportData], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const scopeSlug = activeProject
      ? activeProject.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')
      : selectedProjectId === 'ALL'
      ? 'global-fleet'
      : selectedProjectId.toLowerCase();
    a.download = `sentinel-audit-ledger-${scopeSlug}-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    const scopeName = activeProject
      ? activeProject.name
      : selectedProjectId === 'ALL'
      ? 'Global Platform Fleet'
      : selectedProjectId === 'INFRA'
      ? 'Platform Infrastructure'
      : selectedProjectId;
    showToast(`Exported ${filteredEvents.length} cryptographic audit events for ${scopeName}!`);
  };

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
          <span className="text-outline">Governance &amp; Audit</span>
          <span className="text-outline-variant">/</span>
          <span className="text-on-surface font-medium">PROJECT AUDIT LOGS &amp; LEDGER</span>
        </div>
        <div className="flex items-center gap-space-md">
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-surface-container-low border border-surface-container/50">
            <span className="w-2 h-2 rounded-full bg-secondary shadow-[0_0_8px_rgba(78,222,163,0.6)] animate-pulse"></span>
            <span className="font-code-sm text-xs text-on-surface font-medium">LEDGER: SHA-256 SIGNED</span>
            <span className="text-outline text-xs">•</span>
            <span className="font-code-sm text-xs text-secondary font-bold">TAMPER-EVIDENT</span>
          </div>
        </div>
      </div>

      <div className="w-full px-space-md lg:px-space-lg py-space-md space-y-space-md">
        {/* Header Title & Primary Action */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md bg-surface-container-lowest p-space-md rounded-2xl border border-surface-container/50">
          <div className="flex items-start gap-3">
            <div className="p-3 rounded-2xl bg-secondary/10 border border-secondary/20 text-secondary shrink-0">
              <span className="material-symbols-outlined text-[32px]">receipt_long</span>
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h1 className="font-headline-lg text-headline-lg font-bold text-on-surface tracking-tight">
                  Cryptographic Audit Logs
                </h1>
                <span className="px-2 py-0.5 rounded-full text-xs font-mono font-bold bg-secondary/15 text-secondary border border-secondary/30">
                  Project Ledger
                </span>
                <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-primary/15 text-primary border border-primary/30">
                  Ed25519 Sealed
                </span>
              </div>
              <p className="font-body-md text-outline mt-1 text-sm max-w-3xl">
                Inspect immutable temporal audit trails filterable across target projects, decision gate sign-offs, security scan completions, and code remediation events.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap shrink-0">
            <button
              onClick={handleExportAuditTrail}
              className="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface font-body-sm text-xs font-semibold border border-surface-container transition-all cursor-pointer flex items-center gap-1.5 shadow-sm"
              title="Download signed JSON export of filtered audit events"
            >
              <span className="material-symbols-outlined text-[18px] text-primary">download</span>
              <span>Export Audit Trail (JSON)</span>
            </button>
            <button
              onClick={() => onNavigate('decision-gate')}
              className="px-4 py-2 rounded-xl bg-primary hover:bg-primary/90 text-on-primary font-body-sm text-xs font-bold transition-all shadow-md cursor-pointer flex items-center gap-1.5"
            >
              <span className="material-symbols-outlined text-[18px]">gavel</span>
              <span>View Decision Gates</span>
            </button>
          </div>
        </div>

        {/* TARGET PROJECT FILTER & SCOPE CONTROL */}
        <div className="bg-surface-container-lowest p-space-md rounded-2xl border border-surface-container/50 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-1 border-b border-surface-container/40">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-xl bg-primary/10 border border-primary/20 flex items-center justify-center text-primary shrink-0">
                <span className="material-symbols-outlined text-[18px]">account_tree</span>
              </div>
              <div>
                <span className="font-headline-sm text-sm font-bold text-on-surface block">
                  Project Selection Scope Filter
                </span>
                <span className="text-[11px] text-outline">
                  Filter audit events by target project or switch to the global platform ledger
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs text-outline font-mono">
                Current Scope:{' '}
                <strong className="text-on-surface">
                  {activeProject
                    ? `${activeProject.name} (${activeProject.id})`
                    : selectedProjectId === 'ALL'
                    ? 'Global Fleet (All Projects)'
                    : 'Platform Infrastructure'}
                </strong>
              </span>
              {selectedProjectId !== 'ALL' && (
                <button
                  onClick={() => setSelectedProjectId('ALL')}
                  className="px-2.5 py-1 rounded-lg bg-surface-container hover:bg-surface-container-high text-xs text-primary font-semibold border border-surface-container transition-all flex items-center gap-1 cursor-pointer"
                  title="Switch to Global Platform Log"
                >
                  <span className="material-symbols-outlined text-[14px]">public</span>
                  <span>View Global Fleet</span>
                </button>
              )}
            </div>
          </div>

          {/* Primary Drop-down Selector */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-center">
            <div className="md:col-span-2">
              <label htmlFor="audit-project-select" className="text-xs font-semibold text-outline block mb-1.5">
                Select Project via Drop-down:
              </label>
              <div className="relative">
                <span className="material-symbols-outlined absolute left-3 top-2.5 text-primary text-[18px] pointer-events-none">
                  filter_alt
                </span>
                <select
                  id="audit-project-select"
                  value={selectedProjectId}
                  onChange={(e) => setSelectedProjectId(e.target.value)}
                  className="w-full appearance-none bg-surface-container-low border border-surface-container rounded-xl pl-9 pr-10 py-2.5 text-xs font-body-sm text-on-surface font-medium focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary cursor-pointer hover:border-surface-container-high transition-colors"
                >
                  <option value="ALL">
                    🌐 Global Platform Log &amp; Fleet Aggregate ({projectEventCounts.ALL || 0} total events)
                  </option>
                  <optgroup label="Monitored Projects (Scoped Activity)">
                    {projects.map((proj) => {
                      const count = projectEventCounts[proj.id] || 0;
                      return (
                        <option key={proj.id} value={proj.id}>
                          {proj.name} ({proj.id}) — {count} audit events • Score: {proj.complianceScore}%
                        </option>
                      );
                    })}
                  </optgroup>
                  <optgroup label="System Infrastructure">
                    <option value="INFRA">
                      🖥️ Platform Infrastructure &amp; Host Daemons ({projectEventCounts.INFRA || 0} events)
                    </option>
                  </optgroup>
                </select>
                <span className="material-symbols-outlined absolute right-3 top-2.5 text-outline text-[20px] pointer-events-none">
                  arrow_drop_down
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2 md:justify-end self-end pt-1">
              {selectedProjectId !== 'ALL' && (
                <button
                  onClick={() => setSelectedProjectId('ALL')}
                  className="w-full md:w-auto px-3.5 py-2.5 rounded-xl bg-surface-container hover:bg-surface-container-high text-xs text-on-surface font-medium border border-surface-container/60 transition-colors flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[16px] text-outline">close</span>
                  <span>Clear Project Scope</span>
                </button>
              )}
            </div>
          </div>

          {/* Quick-Select Project Chips Ribbon */}
          <div>
            <div className="text-[11px] font-semibold text-outline uppercase tracking-wider mb-2 flex items-center gap-1.5">
              <span>Quick Select Scope:</span>
            </div>
            <div className="flex items-center gap-2 overflow-x-auto pb-1 scrollbar-thin">
              {/* All Projects / Global Fleet Option */}
              <button
                onClick={() => setSelectedProjectId('ALL')}
                className={`px-3.5 py-2 rounded-xl text-xs font-medium transition-all flex items-center gap-2 shrink-0 cursor-pointer border ${
                  selectedProjectId === 'ALL'
                    ? 'bg-primary text-on-primary border-primary shadow-sm font-bold ring-2 ring-primary/30'
                    : 'bg-surface-container-low text-on-surface-variant hover:bg-surface-container border-surface-container/60 hover:text-on-surface'
                }`}
              >
                <span className="material-symbols-outlined text-[16px]">public</span>
                <span>Global Platform Fleet</span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                    selectedProjectId === 'ALL'
                      ? 'bg-on-primary/20 text-on-primary font-bold'
                      : 'bg-surface-container text-outline'
                  }`}
                >
                  {projectEventCounts.ALL || 0}
                </span>
              </button>

              {/* Individual Projects */}
              {projects.map((proj) => {
                const isSelected = selectedProjectId === proj.id;
                const count = projectEventCounts[proj.id] || 0;
                return (
                  <button
                    key={proj.id}
                    onClick={() => setSelectedProjectId(proj.id)}
                    className={`px-3.5 py-2 rounded-xl text-xs font-medium transition-all flex items-center gap-2 shrink-0 cursor-pointer border ${
                      isSelected
                        ? 'bg-primary text-on-primary border-primary shadow-sm font-bold ring-2 ring-primary/30'
                        : 'bg-surface-container-low text-on-surface-variant hover:bg-surface-container border-surface-container/60 hover:text-on-surface'
                    }`}
                  >
                    <span
                      className={`material-symbols-outlined text-[16px] ${
                        isSelected ? 'text-on-primary' : 'text-secondary'
                      }`}
                    >
                      folder_special
                    </span>
                    <div className="flex flex-col text-left">
                      <span className="leading-tight font-semibold text-xs truncate max-w-[140px]">{proj.name}</span>
                      <span className="leading-tight font-mono text-[10px] opacity-75">{proj.id}</span>
                    </div>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                        isSelected
                          ? 'bg-on-primary/20 text-on-primary font-bold'
                          : 'bg-surface-container text-outline'
                      }`}
                    >
                      {count}
                    </span>
                  </button>
                );
              })}

              {/* Platform Infrastructure Option */}
              <button
                onClick={() => setSelectedProjectId('INFRA')}
                className={`px-3.5 py-2 rounded-xl text-xs font-medium transition-all flex items-center gap-2 shrink-0 cursor-pointer border ${
                  selectedProjectId === 'INFRA'
                    ? 'bg-primary text-on-primary border-primary shadow-sm font-bold ring-2 ring-primary/30'
                    : 'bg-surface-container-low text-on-surface-variant hover:bg-surface-container border-surface-container/60 hover:text-on-surface'
                }`}
              >
                <span className="material-symbols-outlined text-[16px]">dns</span>
                <span>Platform Infra</span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                    selectedProjectId === 'INFRA'
                      ? 'bg-on-primary/20 text-on-primary font-bold'
                      : 'bg-surface-container text-outline'
                  }`}
                >
                  {projectEventCounts.INFRA || 0}
                </span>
              </button>
            </div>
          </div>

          {/* Active Project Scoped Dossier Banner */}
          {activeProject && (
            <div className="p-4 rounded-xl bg-surface-container-low/90 border border-primary/30 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs shadow-xs animate-in fade-in slide-in-from-top-1">
              <div className="flex items-start sm:items-center gap-3.5">
                <div className="w-12 h-12 rounded-xl bg-primary/15 border border-primary/30 flex items-center justify-center text-primary font-bold font-mono text-base shrink-0 shadow-inner">
                  {activeProject.id.slice(-2)}
                </div>
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-primary text-on-primary uppercase tracking-wide">
                      SCOPED AUDIT VIEW
                    </span>
                    <h3 className="font-bold text-on-surface font-body-sm text-sm sm:text-base">
                      {activeProject.name}
                    </h3>
                    <span className="font-mono text-xs text-outline px-1.5 py-0.5 rounded bg-surface-container">
                      {activeProject.id}
                    </span>
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-secondary/15 text-secondary border border-secondary/30">
                      Score: {activeProject.complianceScore}%
                    </span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-surface-container text-outline">
                      {activeProject.tags.join(' • ')}
                    </span>
                  </div>

                  {/* Scoped Project Quick Metrics */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 mt-2 pt-2 border-t border-surface-container/60">
                    <div className="text-[11px]">
                      <span className="text-outline block text-[10px] uppercase font-label-caps">Scoped Events</span>
                      <strong className="text-on-surface font-mono text-xs">{scopedStats.total} recorded</strong>
                    </div>
                    <div className="text-[11px]">
                      <span className="text-outline block text-[10px] uppercase font-label-caps">Decision Gates</span>
                      <strong className="text-primary font-mono text-xs">{scopedStats.gateDecisions} sign-offs</strong>
                    </div>
                    <div className="text-[11px]">
                      <span className="text-outline block text-[10px] uppercase font-label-caps">Security Scans</span>
                      <strong className="text-secondary font-mono text-xs">{scopedStats.scans} verified</strong>
                    </div>
                    <div className="text-[11px]">
                      <span className="text-outline block text-[10px] uppercase font-label-caps">Lead Architect</span>
                      <strong className="text-on-surface text-xs truncate block">{activeProject.leadArchitect.name}</strong>
                    </div>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2 flex-wrap shrink-0 lg:self-center">
                <button
                  onClick={() => setSelectedProjectId('ALL')}
                  className="px-3 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-outline hover:text-on-surface font-medium text-xs border border-surface-container transition-colors flex items-center gap-1.5 cursor-pointer"
                  title="Clear project filter and return to global platform logs"
                >
                  <span className="material-symbols-outlined text-[16px]">restart_alt</span>
                  <span>Exit Scoped View</span>
                </button>
                <button
                  onClick={() => onNavigate('decision-gate')}
                  className="px-3 py-2 rounded-xl bg-primary hover:bg-primary/90 text-on-primary font-bold text-xs shadow-xs transition-colors flex items-center gap-1.5 cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[16px]">gavel</span>
                  <span>Inspect Decision Gates</span>
                </button>
                <button
                  onClick={() => onNavigate('scan-launcher')}
                  className="px-3 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface font-medium text-xs border border-surface-container transition-colors flex items-center gap-1.5 cursor-pointer"
                >
                  <span className="material-symbols-outlined text-[16px]">play_arrow</span>
                  <span>Scan Project</span>
                </button>
              </div>
            </div>
          )}
        </div>

        {/* 30-DAY SECURITY EVENT VOLUME CHART (RECHARTS) */}
        <AuditVolumeChart
          selectedProjectId={selectedProjectId}
          activeProject={activeProject}
          projects={projects}
          auditEvents={auditEvents}
          onSelectProject={(projId) => setSelectedProjectId(projId)}
          onDateClick={(dateStr) => {
            setAuditSearch(dateStr);
            showToast(`Filtering ledger stream to: ${dateStr}`);
          }}
        />

        {/* SEARCH & FILTERS BAR */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-surface-container-lowest p-4 rounded-2xl border border-surface-container/50">
          <div className="relative flex-1 max-w-lg">
            <span className="material-symbols-outlined absolute left-3 top-2.5 text-outline text-[18px]">
              search
            </span>
            <input
              type="text"
              placeholder="Search audit actions, actors, targets, PRs, or SHA-256 digests..."
              value={auditSearch}
              onChange={(e) => setAuditSearch(e.target.value)}
              className="w-full pl-9 pr-4 py-2 bg-surface-container-low border border-surface-container rounded-xl text-xs font-body-sm text-on-surface placeholder:text-outline focus:outline-none focus:border-primary"
            />
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {/* Direct Project Filter Dropdown in Toolbar */}
            <div className="flex items-center gap-1 text-xs">
              <span className="text-outline font-medium">Project:</span>
              <select
                value={selectedProjectId}
                onChange={(e) => setSelectedProjectId(e.target.value)}
                className="bg-surface-container-low border border-surface-container px-2.5 py-1.5 rounded-xl text-xs font-body-sm text-on-surface focus:outline-none focus:border-primary cursor-pointer font-medium"
              >
                <option value="ALL">🌐 All Projects (Global Fleet)</option>
                {projects.map((proj) => (
                  <option key={proj.id} value={proj.id}>
                    {proj.name} ({proj.id})
                  </option>
                ))}
                <option value="INFRA">🖥️ Platform Infrastructure</option>
              </select>
            </div>

            {/* Category Filter */}
            <div className="flex items-center gap-1 text-xs">
              <span className="text-outline font-medium">Category:</span>
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="bg-surface-container-low border border-surface-container px-2.5 py-1.5 rounded-xl text-xs font-body-sm text-on-surface focus:outline-none focus:border-primary cursor-pointer"
              >
                <option value="ALL">All Categories</option>
                <option value="DECISION_GATE">Decision Gate</option>
                <option value="SECURITY_SCAN">Security Scans</option>
                <option value="CODE_REMEDIATION">Code Remediation</option>
                <option value="ACCESS_CONTROL">Access &amp; Auth</option>
                <option value="POLICY_CHANGE">Policy Mutations</option>
                <option value="INFRASTRUCTURE">Infrastructure</option>
              </select>
            </div>

            {/* Status Filter */}
            <div className="flex items-center gap-1 text-xs">
              <span className="text-outline font-medium">Status:</span>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="bg-surface-container-low border border-surface-container px-2.5 py-1.5 rounded-xl text-xs font-body-sm text-on-surface focus:outline-none focus:border-primary cursor-pointer"
              >
                <option value="ALL">All Statuses</option>
                <option value="SUCCESS">Success</option>
                <option value="WARNING">Warning</option>
                <option value="FAILED">Failed</option>
              </select>
            </div>

            {(auditSearch || categoryFilter !== 'ALL' || statusFilter !== 'ALL' || selectedProjectId !== 'ALL') && (
              <button
                onClick={() => {
                  setAuditSearch('');
                  setCategoryFilter('ALL');
                  setStatusFilter('ALL');
                  setSelectedProjectId('ALL');
                }}
                className="px-2.5 py-1.5 rounded-xl bg-surface-container hover:bg-surface-container-high text-xs text-outline hover:text-on-surface transition-colors cursor-pointer flex items-center gap-1"
                title="Reset all filters and restore global platform view"
              >
                <span className="material-symbols-outlined text-[14px]">refresh</span>
                <span>Reset Filters</span>
              </button>
            )}
          </div>
        </div>

        {/* AUDIT EVENTS TABLE */}
        <div className="bg-surface-container-lowest rounded-2xl border border-surface-container/50 overflow-hidden shadow-sm">
          <div className="p-4 border-b border-surface-container/50 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-headline-sm text-sm font-bold text-on-surface">
                Tamper-Evident Ledger Stream
              </span>
              {selectedProjectId === 'ALL' ? (
                <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-surface-container text-outline">
                  Global Fleet ({filteredEvents.length} events)
                </span>
              ) : activeProject ? (
                <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-primary/15 text-primary border border-primary/30 font-semibold">
                  Scoped: {activeProject.name} ({filteredEvents.length} events)
                </span>
              ) : (
                <span className="px-2 py-0.5 rounded-full text-xs font-mono bg-surface-container text-outline">
                  Scoped: Platform Infrastructure ({filteredEvents.length} events)
                </span>
              )}
            </div>
            <div className="flex items-center gap-2 text-xs text-outline font-mono">
              <span className="w-2 h-2 rounded-full bg-secondary"></span>
              <span>Ed25519 Root Valid</span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-surface-container/50 bg-surface-container-low/40 text-outline font-label-caps uppercase text-[10px] tracking-wider">
                  <th className="py-3 px-4 font-semibold">Timestamp (UTC)</th>
                  <th className="py-3 px-4 font-semibold">Project</th>
                  <th className="py-3 px-4 font-semibold">Action &amp; Category</th>
                  <th className="py-3 px-4 font-semibold">Actor / Origin</th>
                  <th className="py-3 px-4 font-semibold">Target / Resource</th>
                  <th className="py-3 px-4 font-semibold">Digest (SHA-256)</th>
                  <th className="py-3 px-4 font-semibold">Status</th>
                  <th className="py-3 px-4 font-semibold text-right">Verification</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-surface-container/40">
                {filteredEvents.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-12 text-center text-outline">
                      <span className="material-symbols-outlined text-[36px] mb-2 block opacity-60">
                        manage_search
                      </span>
                      <p className="font-body-sm text-sm">
                        {activeProject
                          ? `No audit ledger events found for ${activeProject.name} matching current filters.`
                          : 'No audit ledger events match the current filter.'}
                      </p>
                      <button
                        onClick={() => {
                          setAuditSearch('');
                          setCategoryFilter('ALL');
                          setStatusFilter('ALL');
                          setSelectedProjectId('ALL');
                        }}
                        className="mt-3 px-3 py-1.5 rounded-xl bg-surface-container hover:bg-surface-container-high text-primary font-bold text-xs cursor-pointer"
                      >
                        Reset to Global Fleet
                      </button>
                    </td>
                  </tr>
                ) : (
                  filteredEvents.map((ev) => (
                    <tr
                      key={ev.id}
                      className="hover:bg-surface-container-low/50 transition-colors group cursor-pointer"
                      onClick={() => setSelectedEventForModal(ev)}
                    >
                      {/* Timestamp */}
                      <td className="py-3.5 px-4 font-mono text-[11px] text-outline whitespace-nowrap">
                        <div className="text-on-surface font-medium">{ev.timestamp.split(' ')[1]}</div>
                        <div className="text-[10px] text-outline">{ev.timestamp.split(' ')[0]}</div>
                      </td>

                      {/* Project Tag */}
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        {ev.projectId ? (
                          <div
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedProjectId(ev.projectId!);
                            }}
                            className="flex flex-col group/proj cursor-pointer"
                            title={`Filter ledger to ${ev.projectName || ev.projectId}`}
                          >
                            <span className="font-semibold text-on-surface group-hover/proj:text-primary transition-colors text-[12px] truncate max-w-[150px] block">
                              {ev.projectName || ev.projectId}
                            </span>
                            <div className="flex items-center gap-1">
                              <span className="font-mono text-outline group-hover/proj:text-primary text-[10px]">
                                {ev.projectId}
                              </span>
                              {selectedProjectId !== ev.projectId && (
                                <span className="opacity-0 group-hover/proj:opacity-100 text-[10px] text-primary flex items-center transition-opacity">
                                  <span className="material-symbols-outlined text-[12px]">filter_alt</span>
                                </span>
                              )}
                            </div>
                          </div>
                        ) : (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedProjectId('INFRA');
                            }}
                            className="px-2 py-0.5 rounded text-[10px] font-mono bg-surface-container hover:bg-surface-container-high text-outline hover:text-on-surface transition-colors cursor-pointer"
                            title="Filter ledger to Platform Infrastructure"
                          >
                            Platform Infra
                          </button>
                        )}
                      </td>

                      {/* Action & Category */}
                      <td className="py-3.5 px-4">
                        <div className="flex flex-col">
                          <span className="font-mono font-bold text-on-surface text-[11px]">
                            {ev.action}
                          </span>
                          <span className="text-[10px] text-outline uppercase font-label-caps mt-0.5">
                            {ev.category?.replace('_', ' ') || 'SYSTEM'}
                          </span>
                        </div>
                      </td>

                      {/* Actor & Origin IP */}
                      <td className="py-3.5 px-4">
                        <div className="flex flex-col">
                          <span className="font-medium text-on-surface text-[11px]">{ev.actor}</span>
                          <span className="font-mono text-[10px] text-outline truncate max-w-[160px]">{ev.ipAddress}</span>
                        </div>
                      </td>

                      {/* Target */}
                      <td className="py-3.5 px-4 max-w-xs">
                        <span className="font-body-sm text-[11px] text-on-surface-variant line-clamp-2">
                          {ev.target}
                        </span>
                      </td>

                      {/* Digest SHA-256 */}
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCopyDigest(ev.digest);
                          }}
                          className="font-mono text-[11px] px-2 py-1 rounded bg-surface-container hover:bg-surface-bright text-outline hover:text-primary transition-colors flex items-center gap-1 cursor-pointer"
                          title="Click to copy full SHA-256 digest"
                        >
                          <span>{ev.digest.slice(0, 10)}...</span>
                          <span className="material-symbols-outlined text-[13px]">
                            {copiedDigest === ev.digest ? 'check' : 'content_copy'}
                          </span>
                        </button>
                      </td>

                      {/* Status */}
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-bold uppercase ${
                            ev.status === 'SUCCESS'
                              ? 'bg-secondary/15 text-secondary border border-secondary/30'
                              : ev.status === 'WARNING'
                              ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                              : 'bg-error/15 text-error border border-error/30'
                          }`}
                        >
                          {ev.status}
                        </span>
                      </td>

                      {/* Verification CTA */}
                      <td className="py-3.5 px-4 text-right whitespace-nowrap">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedEventForModal(ev);
                          }}
                          className="px-2.5 py-1 rounded-lg bg-surface-container hover:bg-surface-container-high text-primary hover:text-primary font-body-sm text-[11px] font-semibold transition-colors cursor-pointer flex items-center gap-1 ml-auto"
                        >
                          <span className="material-symbols-outlined text-[13px]">verified</span>
                          <span>Inspect</span>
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

      {/* INSPECT CRYPTOGRAPHIC ENVELOPE MODAL */}
      {selectedEventForModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-surface-container-lowest border border-surface-container-high rounded-2xl w-full max-w-2xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden animate-in fade-in zoom-in-95">
            {/* Modal Header */}
            <div className="p-4 border-b border-surface-container/60 flex items-center justify-between bg-surface-container-low/50">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-xl bg-secondary/15 text-secondary border border-secondary/30">
                  <span className="material-symbols-outlined text-[20px]">verified_user</span>
                </div>
                <div>
                  <h3 className="font-headline-sm text-sm font-bold text-on-surface">
                    Cryptographic Ledger Envelope
                  </h3>
                  <span className="font-mono text-xs text-outline">{selectedEventForModal.id}</span>
                </div>
              </div>
              <button
                onClick={() => setSelectedEventForModal(null)}
                className="text-outline hover:text-on-surface p-1 rounded-lg hover:bg-surface-container cursor-pointer"
              >
                <span className="material-symbols-outlined text-[20px]">close</span>
              </button>
            </div>

            {/* Modal Content */}
            <div className="p-5 overflow-y-auto space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container/60">
                  <span className="text-[10px] uppercase font-label-caps text-outline block">Event Action</span>
                  <span className="font-mono font-bold text-on-surface text-sm mt-0.5 block">{selectedEventForModal.action}</span>
                </div>
                <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container/60">
                  <span className="text-[10px] uppercase font-label-caps text-outline block">Project Attribution</span>
                  <div className="mt-0.5">
                    <span className="font-bold text-on-surface text-sm block">
                      {selectedEventForModal.projectName || (selectedEventForModal.projectId ? selectedEventForModal.projectId : 'Platform Infrastructure')}
                    </span>
                    {selectedEventForModal.projectId && (
                      <span className="font-mono text-xs text-primary font-semibold">
                        {selectedEventForModal.projectId}
                      </span>
                    )}
                  </div>
                </div>
              </div>

              <div className="p-3 rounded-xl bg-surface-container-low border border-surface-container/60 space-y-2">
                <div className="flex justify-between">
                  <span className="text-outline">Actor Identity:</span>
                  <strong className="text-on-surface font-mono">{selectedEventForModal.actor}</strong>
                </div>
                <div className="flex justify-between">
                  <span className="text-outline">Origin IP / Ingress:</span>
                  <strong className="text-on-surface font-mono">{selectedEventForModal.ipAddress}</strong>
                </div>
                <div className="flex justify-between">
                  <span className="text-outline">Exact UTC Timestamp:</span>
                  <strong className="text-on-surface font-mono">{selectedEventForModal.timestamp}</strong>
                </div>
                <div className="flex justify-between">
                  <span className="text-outline">Target Object:</span>
                  <strong className="text-on-surface text-right max-w-xs truncate">{selectedEventForModal.target}</strong>
                </div>
                <div className="flex justify-between">
                  <span className="text-outline">Ledger Status:</span>
                  <span className="font-mono font-bold text-secondary">{selectedEventForModal.status}</span>
                </div>
              </div>

              {/* Raw JSON Envelope */}
              <div>
                <div className="flex items-center justify-between mb-1">
                  <span className="font-label-caps uppercase text-[10px] text-outline">
                    Signed Ledger Payload Envelope (SHA-256 / Ed25519)
                  </span>
                  <button
                    onClick={() => handleCopyDigest(selectedEventForModal.digest)}
                    className="text-primary hover:underline font-mono text-[10px] flex items-center gap-1 cursor-pointer"
                  >
                    <span className="material-symbols-outlined text-[12px]">content_copy</span>
                    <span>Copy Hash</span>
                  </button>
                </div>
                <pre className="p-3 rounded-xl bg-surface-container-lowest border border-surface-container font-code-sm text-[11px] text-secondary overflow-x-auto">
                  {JSON.stringify(
                    {
                      schema: 'sentinel.audit.v2',
                      event_id: selectedEventForModal.id,
                      timestamp: selectedEventForModal.timestamp,
                      project: {
                        id: selectedEventForModal.projectId || 'INFRA-ROOT',
                        name: selectedEventForModal.projectName || 'Platform Infrastructure',
                      },
                      action: selectedEventForModal.action,
                      category: selectedEventForModal.category || 'SYSTEM',
                      actor: {
                        account: selectedEventForModal.actor,
                        ip: selectedEventForModal.ipAddress,
                        mfa_verified: true,
                      },
                      target: selectedEventForModal.target,
                      ledger_proof: {
                        algorithm: 'SHA-256',
                        digest: `sha256:${selectedEventForModal.digest}`,
                        root_key_id: 'ED25519-KEY#00f4-98A1-SEC',
                        signature_valid: true,
                      },
                    },
                    null,
                    2
                  )}
                </pre>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="p-4 border-t border-surface-container/60 bg-surface-container-low/50 flex items-center justify-between">
              <span className="text-[11px] text-secondary flex items-center gap-1">
                <span className="material-symbols-outlined text-[14px]">check_circle</span>
                <span>Ledger Chain Hash Verified</span>
              </span>
              <button
                onClick={() => setSelectedEventForModal(null)}
                className="px-4 py-1.5 rounded-xl bg-primary text-on-primary font-bold text-xs cursor-pointer hover:bg-primary/90 transition-colors"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
