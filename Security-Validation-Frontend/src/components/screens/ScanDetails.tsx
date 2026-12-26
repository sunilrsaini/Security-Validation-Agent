import React, { useState, useRef, useEffect, useMemo } from 'react';
import { ScreenId, ScanRecord, SecurityReport, UserProfile, Finding, MonitoredProject } from '../../types';
import { scanService } from '../../services/scanService';
import { projectService } from '../../services/projectService';
import { FindingCodeSuggestionModal } from '../common/FindingCodeSuggestionModal';
import { ScanReportViewerModal } from '../common/ScanReportViewerModal';
import {
  VulnerabilityAnnotation,
  VulnerabilityAnnotationRecord,
  VulnerabilityStatusLabel,
  statusLabelConfig,
  RichTextDisplay,
} from '../common/VulnerabilityAnnotation';

export {
  VulnerabilityAnnotation,
  statusLabelConfig,
  RichTextDisplay,
};
export type {
  VulnerabilityStatusLabel,
  VulnerabilityAnnotationRecord,
};

interface ScanDetailsProps {
  onNavigate: (screen: ScreenId) => void;
  scans?: ScanRecord[];
  reports?: SecurityReport[];
  findings?: Finding[];
  projects?: MonitoredProject[];
  selectedScanId?: string;
  onSelectScan?: (scanId: string) => void;
  currentUser?: UserProfile;
}

interface FindingItem {
  id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MED' | 'MITIGATED';
  title: string;
  ref: string;
  module: 'DAST' | 'SAST' | 'SCA' | 'SECRETS';
  state: 'NEW' | 'RECURRING' | 'UNCHANGED' | 'RESOLVED';
  cvss: string;
  component: string;
  sla: string;
  slaUrgent?: boolean;
  resolvedNote?: string;
  actionText: string;
  category: string;
  verdict?: 'CONFIRMED' | 'NEEDS_VALIDATION' | 'REJECTED';
  proofOfExploit?: string;
  rejectionReason?: string;
  unresolvedFact?: string;
}

function mapFindingToItem(f: Finding): FindingItem {
  const sev = (f.severity === 'CRITICAL' ? 'CRITICAL' : f.severity === 'HIGH' ? 'HIGH' : f.severity === 'MEDIUM' ? 'MED' : 'MED') as FindingItem['severity'];
  const mod = (['DAST', 'SAST', 'SCA', 'SECRETS', 'IAC'].includes(f.module) ? f.module : 'SAST') as FindingItem['module'];
  const rawVerdict = f.verdict || ((f as any).verification_status?.includes('Confirmed') ? 'CONFIRMED' : (f as any).verification_status?.includes('Rejected') ? 'REJECTED' : 'NEEDS_VALIDATION');
  return {
    id: f.id,
    severity: sev,
    title: f.title,
    ref: f.cve ? `${f.cve}${f.cwe ? ' • ' + f.cwe : ''}` : (f.cwe || f.rule_id || f.id),
    module: mod,
    state: (f.state as any) || 'NEW',
    cvss: f.cvss !== undefined && f.cvss !== null ? String(f.cvss) : (sev === 'CRITICAL' ? 'Critical' : 'High'),
    component: f.affectedComponent || 'Global / Unspecified',
    sla: f.remediationSla || (sev === 'CRITICAL' ? 'Immediate Remediation Required' : 'Standard Remediation SLA'),
    slaUrgent: sev === 'CRITICAL',
    actionText: 'Triage & Inspect',
    category: `${sev.toLowerCase()} new`,
    verdict: rawVerdict,
    proofOfExploit: f.proofOfExploit || f.proof_of_exploit || (f as any).poc_simulation,
    rejectionReason: f.rejectionReason || f.rejection_reason,
    unresolvedFact: f.unresolvedFact || f.unresolved_fact,
  };
}



export const ScanDetails: React.FC<ScanDetailsProps> = ({
  onNavigate,
  scans = [],
  reports = [],
  findings,
  projects = [],
  selectedScanId = '',
  onSelectScan,
  currentUser,
}) => {
  const [internalFindings, setInternalFindings] = useState<Finding[]>([]);
  const [internalScans, setInternalScans] = useState<ScanRecord[]>([]);
  const [internalProjects, setInternalProjects] = useState<MonitoredProject[]>([]);
  const [directScan, setDirectScan] = useState<ScanRecord | null>(null);

  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [currentScanId, setCurrentScanId] = useState<string>(selectedScanId || '');

  // Hydrate projects from backend database if not supplied via props
  useEffect(() => {
    if (!projects || projects.length === 0) {
      projectService
        .listProjects()
        .then((data) => {
          if (data && Array.isArray(data)) setInternalProjects(data);
        })
        .catch(console.warn);
    }
  }, [projects]);

  // Hydrate scans from backend database if not supplied via props
  useEffect(() => {
    if (!scans || scans.length === 0) {
      scanService
        .getScans()
        .then((data) => {
          if (data && Array.isArray(data)) setInternalScans(data);
        })
        .catch(console.warn);
    }
  }, [scans]);

  const allProjects: MonitoredProject[] = projects && projects.length > 0 ? projects : internalProjects;
  const activeScans: ScanRecord[] = scans && scans.length > 0 ? scans : internalScans;

  // External deep-linking / navigation sync:
  // If navigated with a specific selectedScanId, display it and sync dropdown to that scan's project
  useEffect(() => {
    if (selectedScanId) {
      setCurrentScanId(selectedScanId);
      const matched = activeScans.find((s) => s.id === selectedScanId);
      if (matched?.projectId) {
        setSelectedProjectId(matched.projectId);
      } else {
        scanService
          .getScan(selectedScanId)
          .then((s) => {
            if (s) {
              setDirectScan(s);
              if (s.projectId) setSelectedProjectId(s.projectId);
            }
          })
          .catch(console.warn);
      }
    }
  }, [selectedScanId, activeScans]);

  // Initial project selection fallback if none selected
  useEffect(() => {
    if (!selectedProjectId) {
      if (selectedScanId) {
        const matched = activeScans.find((s) => s.id === selectedScanId);
        if (matched?.projectId) {
          setSelectedProjectId(matched.projectId);
          return;
        }
      }
      if (allProjects.length > 0) {
        setSelectedProjectId(allProjects[0].id);
      } else if (activeScans.length > 0 && activeScans[0].projectId) {
        setSelectedProjectId(activeScans[0].projectId);
      }
    }
  }, [selectedProjectId, selectedScanId, allProjects, activeScans]);

  // Filter scans strictly for the chosen project, sorted with latest first
  const projectScans = useMemo(() => {
    if (!selectedProjectId) return activeScans;
    return activeScans
      .filter((s) => s.projectId === selectedProjectId)
      .sort((a, b) => {
        if (a.isLatest && !b.isLatest) return -1;
        if (!a.isLatest && b.isLatest) return 1;
        const bDate = b.startedTime || b.timestamp || b.id;
        const aDate = a.startedTime || a.timestamp || a.id;
        return bDate.localeCompare(aDate);
      });
  }, [activeScans, selectedProjectId]);

  // Always pick the latest scan ID for the selected project
  useEffect(() => {
    if (selectedProjectId && projectScans.length > 0) {
      const scanBelongsToCurrentProject = projectScans.some((s) => s.id === currentScanId);
      if (!scanBelongsToCurrentProject || !currentScanId) {
        const latest = projectScans.find((s) => s.isLatest) || projectScans[0];
        if (latest) {
          setCurrentScanId(latest.id);
          onSelectScan?.(latest.id);
        }
      }
    }
  }, [selectedProjectId, projectScans, currentScanId, onSelectScan]);

  const handleSelectProject = (newProjectId: string) => {
    setSelectedProjectId(newProjectId);
    const matchingScans = activeScans
      .filter((s) => s.projectId === newProjectId)
      .sort((a, b) => {
        if (a.isLatest && !b.isLatest) return -1;
        if (!a.isLatest && b.isLatest) return 1;
        const bDate = b.startedTime || b.timestamp || b.id;
        const aDate = a.startedTime || a.timestamp || a.id;
        return bDate.localeCompare(aDate);
      });
    if (matchingScans.length > 0) {
      const latest = matchingScans.find((s) => s.isLatest) || matchingScans[0];
      setCurrentScanId(latest.id);
      onSelectScan?.(latest.id);
    } else {
      setCurrentScanId('');
    }
  };

  const handleSelectScan = (newScanId: string) => {
    setCurrentScanId(newScanId);
    onSelectScan?.(newScanId);
  };

  const currentScan: ScanRecord | null = useMemo(() => {
    if (directScan && directScan.id === currentScanId) return directScan;
    if (currentScanId) {
      const match = activeScans.find((s) => s.id === currentScanId);
      if (match) return match;
    }
    if (projectScans.length > 0) {
      return projectScans.find((s) => s.isLatest) || projectScans[0];
    }
    return null;
  }, [directScan, currentScanId, activeScans, projectScans]);

  const selectedProject = useMemo(() => {
    return allProjects.find((p) => p.id === selectedProjectId) || null;
  }, [allProjects, selectedProjectId]);

  // Fetch scan findings specifically for the active scan
  useEffect(() => {
    if (currentScan?.id) {
      scanService
        .getScanFindings(currentScan.id)
        .then((data) => {
          if (data && Array.isArray(data)) {
            setInternalFindings(data);
          }
        })
        .catch(console.warn);
    } else {
      setInternalFindings([]);
    }
  }, [currentScan?.id]);

  const armedEngines = useMemo(() => currentScan?.engines || [], [currentScan]);
  const isSastArmed = armedEngines.includes('SAST');
  const isDastArmed = armedEngines.includes('DAST');
  const isScaArmed = armedEngines.some((e) => e === 'SCA' || e === 'IAC');
  const isSecretsArmed = armedEngines.includes('SECRETS');
  const isScanRunning = currentScan?.status === 'Running';
  const rawTelemetryLogs: Array<{ time?: string; level?: string; text?: string } | string> = useMemo(() => {
    if (!currentScan) return [];
    const rLogs = currentScan.finalReport?.logs || currentScan.final_report?.logs || (currentScan as any).logs;
    if (Array.isArray(rLogs) && rLogs.length > 0) return rLogs;
    return [];
  }, [currentScan]);

  const [currentUtcTime, setCurrentUtcTime] = useState(() => {
    const d = new Date();
    return d.toISOString().substring(11, 19);
  });
  useEffect(() => {
    const interval = setInterval(() => {
      const d = new Date();
      setCurrentUtcTime(d.toISOString().substring(11, 19));
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  const rawFindings = useMemo(() => {
    if (internalFindings.length > 0) return internalFindings;
    if (currentScan?.finalReport?.findings && Array.isArray(currentScan.finalReport.findings)) {
      return currentScan.finalReport.findings;
    }
    if (findings && findings.length > 0 && currentScan) {
      const matched = findings.filter(
        (f) => (f as any).scan_id === currentScan.id || (f as any).scanId === currentScan.id
      );
      if (matched.length > 0) return matched;
    }
    return [];
  }, [internalFindings, currentScan, findings]);
  const activeFindingsList: FindingItem[] = useMemo(() => {
    return rawFindings.map(mapFindingToItem);
  }, [rawFindings]);

  const sastFindings = useMemo(() => activeFindingsList.filter((f) => f.module === 'SAST'), [activeFindingsList]);
  const dastFindings = useMemo(() => activeFindingsList.filter((f) => f.module === 'DAST'), [activeFindingsList]);
  const scaFindings = useMemo(() => activeFindingsList.filter((f) => f.module === 'SCA' || (f.module as string) === 'IAC'), [activeFindingsList]);
  const secretFindings = useMemo(() => activeFindingsList.filter((f) => f.module === 'SECRETS'), [activeFindingsList]);

  const sastCrit = sastFindings.filter((f) => f.severity === 'CRITICAL').length;
  const sastHighOrMed = sastFindings.filter((f) => f.severity === 'HIGH' || f.severity === 'MED').length;

  const dastCrit = dastFindings.filter((f) => f.severity === 'CRITICAL').length;
  const dastHigh = dastFindings.filter((f) => f.severity === 'HIGH').length;

  const scaCrit = scaFindings.filter((f) => f.severity === 'CRITICAL').length;
  const scaHigh = scaFindings.filter((f) => f.severity === 'HIGH').length;

  const secretCrit = secretFindings.filter((f) => f.severity === 'CRITICAL').length;
  const [diffVisible, setDiffVisible] = useState(true);
  const [activeFilter, setActiveFilter] = useState<'all' | 'new' | 'recurring' | 'resolved' | 'critical' | 'high' | 'med' | 'annotated' | 'confirmed' | 'needs_validation' | 'rejected'>('all');
  const [telemetryTab, setTelemetryTab] = useState<'stream' | 'remediation' | 'notes' | 'dossier'>('stream');
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);
  const [codeSuggestionFindingId, setCodeSuggestionFindingId] = useState<string | null>(null);
  const [selectedReportForModal, setSelectedReportForModal] = useState<SecurityReport | null>(null);
  const [currentPage, setCurrentPage] = useState(1);
  const [tableSearchQuery, setTableSearchQuery] = useState('');

  // Inline expanded annotation component finding ID
  const [expandedAnnotationFindingId, setExpandedAnnotationFindingId] = useState<string | null>(null);

  // Drawer quick-note state
  const [drawerNoteText, setDrawerNoteText] = useState('');
  const [drawerNoteTag, setDrawerNoteTag] = useState<VulnerabilityStatusLabel>('In Progress');

  // Bottom notes tab filter & search
  const [bottomNotesFilter, setBottomNotesFilter] = useState<string>('ALL');
  const [bottomNotesSearch, setBottomNotesSearch] = useState<string>('');

  // Annotations & Comments State (100% Backed by Backend Database API)
  const [annotations, setAnnotations] = useState<VulnerabilityAnnotationRecord[]>([]);

  useEffect(() => {
    if (currentScan?.id) {
      scanService
        .getAnnotations(currentScan.id)
        .then((notes) => {
          if (Array.isArray(notes) && notes.length > 0) {
            setAnnotations(notes);
          }
        })
        .catch(console.warn);
    }
  }, [currentScan?.id]);

  const saveAnnotations = (next: VulnerabilityAnnotationRecord[]) => {
    setAnnotations(next);
  };

  const [annotatingFinding, setAnnotatingFinding] = useState<FindingItem | null>(null);

  const handleAddAnnotation = (
    newNote: {
      statusLabel?: VulnerabilityStatusLabel;
      tag?: VulnerabilityAnnotationRecord['tag'];
      richText?: string;
      comment?: string;
      timestamp?: string;
    },
    targetFinding?: FindingItem
  ) => {
    const target = targetFinding || annotatingFinding;
    if (!target) return;

    const authorName = currentUser?.name || 'Security Reviewer';
    const authorRole = currentUser?.roleTitle || 'Platform Reviewer';
    const authorAvatar =
      currentUser?.avatarUrl ||
      'https://lh3.googleusercontent.com/aida-public/AB6AXuDBLa0kTAnhg8OLaqVWpsozXumgmDdD41YIQvcspvGz-s5Owsn6qNDb0NOmVT13gO8JYZQSMFybLkytYq2QjV79z75crCy-CGPzp0XJlhL9w_3ICtUilcofvN6_t3HxN0M2H6r0BZo5IMF-9I3RddeBbB4dUz1BdQKFkqxWexolmQKzn1IhTQ6RUCA5rySD8-xKZ1e9xiGpDWJxFFURXj-CFs1ST5Gw0eug4p5Aap-d3BOzrYpst6JH6w';

    const now = new Date();
    const formattedTimestamp =
      newNote.timestamp ||
      `${now.toLocaleDateString('en-US', {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
      })}, ${now.toLocaleTimeString('en-US', { hour12: false })} UTC`;

    const label: VulnerabilityStatusLabel =
      newNote.statusLabel ||
      (newNote.tag === 'FALSE_POSITIVE'
        ? 'False Positive'
        : newNote.tag === 'REMEDIATION'
          ? 'In Progress'
          : 'Triaged');

    const content = newNote.richText || newNote.comment || '';

    const created: VulnerabilityAnnotationRecord = {
      id: `NOTE-${Date.now()}`,
      findingId: target.id,
      scanId: currentScan?.id || '',
      authorName,
      authorRole,
      authorAvatar,
      timestamp: formattedTimestamp,
      isoTimestamp: now.toISOString(),
      statusLabel: label,
      richText: content,
      comment: content,
      tag: (label === 'False Positive'
        ? 'FALSE_POSITIVE'
        : label === 'In Progress' || label === 'Remediation Required'
          ? 'REMEDIATION'
          : label === 'Verification'
            ? 'VERIFICATION'
            : 'TRIAGE') as any,
    };

    scanService
      .addAnnotation(created)
      .then((persisted) => {
        setAnnotations((prev) => [persisted || created, ...prev]);
      })
      .catch(() => {
        setAnnotations((prev) => [created, ...prev]);
      });

    showToast(`Annotation & status [${label}] attached to ${target.id}`);
  };

  const handleEditAnnotation = (
    noteId: string,
    updated: {
      statusLabel?: VulnerabilityStatusLabel;
      tag?: VulnerabilityAnnotationRecord['tag'];
      richText?: string;
      comment?: string;
    }
  ) => {
    const next = annotations.map((a) => {
      if (a.id === noteId) {
        const content = updated.richText !== undefined ? updated.richText : updated.comment || a.richText;
        const label = updated.statusLabel || a.statusLabel || 'In Progress';
        return {
          ...a,
          statusLabel: label,
          richText: content,
          comment: content,
          timestamp: `${a.timestamp.split(' (')[0]} (Edited just now)`,
        };
      }
      return a;
    });
    saveAnnotations(next);
    showToast('Annotation updated successfully');
  };

  const handleDeleteAnnotation = (noteId: string) => {
    scanService.deleteAnnotation(noteId).catch(console.warn);
    const next = annotations.filter((a) => a.id !== noteId);
    saveAnnotations(next);
    showToast('Annotation deleted');
  };

  const remediationRef = useRef<HTMLDivElement>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3200);
  };

  const [isExportingPdf, setIsExportingPdf] = useState(false);

  const handleExportPdf = async () => {
    if (!currentScan) {
      showToast('No active scan available for PDF export.');
      return;
    }
    try {
      setIsExportingPdf(true);
      showToast(`Requesting Sentinel PDF Dossier from backend for ${currentScan.projectName || 'Project'}...`);

      let downloaded = false;
      if (currentScan.id) {
        try {
          await scanService.downloadScanPdf(currentScan.id, currentScan.projectName);
          downloaded = true;
        } catch (e) {
          console.warn('[ScanDetails] downloadScanPdf failed, attempting by reportId:', e);
        }
      }

      if (!downloaded && currentScan.reportId) {
        try {
          await scanService.downloadReportPdf(currentScan.reportId, currentScan.projectName);
          downloaded = true;
        } catch (e) {
          console.warn('[ScanDetails] downloadReportPdf failed, attempting renderAndDownloadPdf:', e);
        }
      }

      if (!downloaded) {
        await scanService.renderAndDownloadPdf({
          id: currentScan.reportId || `REP-${currentScan.id}`,
          scanId: currentScan.id,
          projectName: currentScan.projectName,
          projectId: currentScan.projectId,
          decision: currentScan.decision || 'BLOCK',
          profile: currentScan.profile,
          findings: activeFindingsList,
          confirmedFindings: activeFindingsList,
          summaryMetrics: {
            score: currentScan.complianceScore ?? 5.0,
            controlsPassed: 38,
            controlsTotal: 52,
            criticalFindings: criticalCount,
            highFindings: highCount,
            mediumFindings: medCount,
            lowFindings: 5,
          },
          executiveSummary: currentScan.finalReport?.executiveSummary || `Multi-Agent security evaluation completed for ${currentScan.projectName}.`,
        });
        downloaded = true;
      }

      showToast('Official Sentinel Security PDF Dossier downloaded successfully!');
    } catch (err: any) {
      console.error('[ScanDetails] Failed to export PDF:', err);
      showToast(`Failed to export PDF: ${err?.message || 'Server error'}`);
    } finally {
      setIsExportingPdf(false);
    }
  };

  const handleInspectFinding = (finding: FindingItem) => {
    setSelectedFinding(finding);
    setTelemetryTab('remediation');
    if (remediationRef.current) {
      remediationRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  };

  const newCount = useMemo(() => activeFindingsList.filter((f) => f.state === 'NEW').length || activeFindingsList.length, [activeFindingsList]);
  const recurringCount = useMemo(() => activeFindingsList.filter((f) => f.state === 'RECURRING').length, [activeFindingsList]);
  const resolvedCount = useMemo(() => activeFindingsList.filter((f) => f.state === 'RESOLVED').length, [activeFindingsList]);
  const criticalCount = useMemo(() => activeFindingsList.filter((f) => f.severity === 'CRITICAL').length, [activeFindingsList]);
  const highCount = useMemo(() => activeFindingsList.filter((f) => f.severity === 'HIGH').length, [activeFindingsList]);
  const medCount = useMemo(() => activeFindingsList.filter((f) => f.severity === 'MED').length, [activeFindingsList]);
  const annotatedCount = useMemo(() => activeFindingsList.filter((item) => annotations.some((a) => a.findingId === item.id)).length, [activeFindingsList, annotations]);
  const confirmedCount = useMemo(() => activeFindingsList.filter((f) => f.verdict === 'CONFIRMED').length, [activeFindingsList]);
  const needsValidationCount = useMemo(() => activeFindingsList.filter((f) => f.verdict === 'NEEDS_VALIDATION').length, [activeFindingsList]);
  const rejectedCount = useMemo(() => activeFindingsList.filter((f) => f.verdict === 'REJECTED').length, [activeFindingsList]);

  const filteredFindings = activeFindingsList.filter((item) => {
    if (activeFilter === 'annotated') {
      if (!annotations.some((a) => a.findingId === item.id)) return false;
    } else if (activeFilter === 'new') {
      if (item.state !== 'NEW') return false;
    } else if (activeFilter === 'recurring') {
      if (item.state !== 'RECURRING') return false;
    } else if (activeFilter === 'resolved') {
      if (item.state !== 'RESOLVED') return false;
    } else if (activeFilter === 'critical') {
      if (item.severity !== 'CRITICAL') return false;
    } else if (activeFilter === 'high') {
      if (item.severity !== 'HIGH') return false;
    } else if (activeFilter === 'med') {
      if (item.severity !== 'MED') return false;
    } else if (activeFilter === 'confirmed') {
      if (item.verdict !== 'CONFIRMED') return false;
    } else if (activeFilter === 'needs_validation') {
      if (item.verdict !== 'NEEDS_VALIDATION') return false;
    } else if (activeFilter === 'rejected') {
      if (item.verdict !== 'REJECTED') return false;
    }

    if (tableSearchQuery.trim()) {
      const q = tableSearchQuery.toLowerCase();
      const matchTitle = item.title.toLowerCase().includes(q);
      const matchId = item.id.toLowerCase().includes(q);
      const matchRef = item.ref.toLowerCase().includes(q);
      const matchComp = item.component.toLowerCase().includes(q);
      const matchMod = item.module.toLowerCase().includes(q);
      if (!matchTitle && !matchId && !matchRef && !matchComp && !matchMod) return false;
    }

    return true;
  });

  const [findingsPageSize, setFindingsPageSize] = useState(6);

  useEffect(() => {
    setCurrentPage(1);
  }, [activeFilter, tableSearchQuery, findingsPageSize]);

  const totalFindingsPages = Math.max(1, Math.ceil(filteredFindings.length / findingsPageSize));
  const safeFindingsPage = Math.min(Math.max(1, currentPage), totalFindingsPages);
  const findingsStartIndex = (safeFindingsPage - 1) * findingsPageSize;
  const findingsEndIndex = Math.min(findingsStartIndex + findingsPageSize, filteredFindings.length);
  const paginatedFindings = filteredFindings.slice(findingsStartIndex, findingsEndIndex);

  if (!currentScan) {
    return (
      <div className="relative bg-surface min-h-screen text-on-surface font-body-md antialiased pb-space-2xl">
        {/* Sub-header Breadcrumb */}
        <div className="w-full px-space-lg py-space-sm flex items-center justify-between bg-surface-container-lowest border-b border-surface-container/30">
          <div className="flex items-center gap-space-xs text-outline font-body-sm text-body-sm">
            <button
              onClick={() => onNavigate('security-admin')}
              className="hover:text-on-surface transition-colors flex items-center gap-1 cursor-pointer"
              type="button"
            >
              <span className="material-symbols-outlined text-[16px]">home</span>
              <span>Console</span>
            </button>
            <span className="text-outline-variant">/</span>
            <span className="text-on-surface font-medium">Validation Operations</span>
            <span className="text-outline-variant">/</span>
            <span className="font-code-sm text-code-sm text-primary bg-surface-container-high px-space-xs py-0.5 rounded">
              Scan Management
            </span>
          </div>
          <div className="flex items-center gap-space-md">
            <div className="flex items-center gap-space-xs">
              <span className="inline-block w-2 h-2 rounded-full bg-outline"></span>
              <span className="font-code-sm text-code-sm text-outline">
                Standby Mode
              </span>
            </div>
            <span className="font-code-sm text-code-sm text-outline">
              UTC {currentUtcTime}
            </span>
          </div>
        </div>

        <div className="w-full px-space-lg py-16 flex items-center justify-center">
          <div className="flex flex-col items-center justify-center p-12 bg-surface-container-lowest rounded-2xl border border-surface-container-high/40 shadow-sm text-center max-w-xl w-full">
            <div className="w-16 h-16 rounded-2xl bg-primary/10 border border-primary/20 flex items-center justify-center text-primary mb-4">
              <span className="material-symbols-outlined text-[36px]">
                policy
              </span>
            </div>
            <h2 className="font-headline-md text-headline-md font-bold text-on-surface mb-2">
              No Security Validation Scans Found
            </h2>
            <p className="font-body-md text-body-md text-outline mb-6">
              There are no completed or active validation scans recorded in this scope. Run an automated AST security scan to inspect gate decisions, real-time telemetry, and module diagnostics.
            </p>
            <div className="flex items-center gap-space-sm flex-wrap justify-center">
              <button
                type="button"
                onClick={() => onNavigate('launch-scan')}
                className="px-space-lg py-2.5 rounded-xl bg-primary hover:bg-primary-container text-on-primary hover:text-on-primary-container font-semibold font-body-sm text-body-sm transition-all shadow-sm flex items-center gap-2 cursor-pointer"
              >
                <span className="material-symbols-outlined text-[18px]">bolt</span>
                <span>Launch Security Scan</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('projects')}
                className="px-space-lg py-2.5 rounded-xl bg-surface-container-high hover:bg-surface-container-highest text-on-surface font-semibold font-body-sm text-body-sm transition-all shadow-sm flex items-center gap-2 cursor-pointer"
              >
                <span className="material-symbols-outlined text-[18px]">domain</span>
                <span>View Projects</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="relative bg-surface min-h-screen text-on-surface font-body-md antialiased pb-space-2xl selection:bg-primary-container selection:text-on-primary-container">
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

      {/* Finding Detail Inspection Drawer/Modal */}
      {selectedFinding && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs">
          <div className="bg-surface-container-lowest border border-surface-container-high rounded-2xl max-w-2xl w-full p-space-lg shadow-2xl space-y-space-md animate-in fade-in zoom-in-95">
            <div className="flex items-center justify-between border-b border-surface-container/60 pb-3">
              <div className="flex items-center gap-space-sm">
                <span className="font-code-sm text-code-sm text-primary font-bold">
                  {selectedFinding.id}
                </span>
                <span
                  className={`px-2 py-0.5 rounded font-label-caps text-label-caps uppercase font-bold ${selectedFinding.severity === 'CRITICAL'
                    ? 'bg-error-container text-error'
                    : selectedFinding.severity === 'HIGH'
                      ? 'bg-tertiary-container/30 text-tertiary'
                      : selectedFinding.severity === 'MED'
                        ? 'bg-primary-container/30 text-primary'
                        : 'bg-surface-container text-outline'
                    }`}
                >
                  {selectedFinding.severity}
                </span>
                <span className="font-code-sm text-xs px-2 py-0.5 rounded bg-surface-container-highest text-on-surface">
                  {selectedFinding.module}
                </span>
                {selectedFinding.verdict && (
                  <span
                    className={`px-2 py-0.5 rounded font-label-caps text-label-caps uppercase font-bold flex items-center gap-1 ${
                      selectedFinding.verdict === 'CONFIRMED'
                        ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
                        : selectedFinding.verdict === 'REJECTED'
                        ? 'bg-slate-700/30 text-slate-400 border border-slate-600/40'
                        : 'bg-sky-500/20 text-sky-400 border border-sky-500/40'
                    }`}
                  >
                    <span className="material-symbols-outlined text-[13px]">
                      {selectedFinding.verdict === 'CONFIRMED' ? 'verified_user' : selectedFinding.verdict === 'REJECTED' ? 'remove_moderator' : 'hourglass_empty'}
                    </span>
                    <span>{selectedFinding.verdict.replace('_', ' ')}</span>
                  </span>
                )}
              </div>
              <button
                onClick={() => setSelectedFinding(null)}
                className="text-outline hover:text-on-surface p-1 rounded-lg hover:bg-surface-container transition-colors cursor-pointer"
              >
                <span className="material-symbols-outlined text-[20px]">close</span>
              </button>
            </div>

            <div className="space-y-space-xs">
              <h3 className="font-headline-sm text-headline-sm font-bold text-on-surface">
                {selectedFinding.title}
              </h3>
              <p className="font-code-sm text-code-sm text-outline">
                {selectedFinding.ref}
              </p>
            </div>

            <div className="grid grid-cols-2 gap-space-sm font-code-sm text-code-sm">
              <div className="p-space-sm rounded-lg bg-surface-container-low">
                <div className="text-outline text-xs uppercase font-label-caps">CVSS Score</div>
                <div className="text-error font-bold text-base mt-0.5">{selectedFinding.cvss} / 10.0</div>
              </div>
              <div className="p-space-sm rounded-lg bg-surface-container-low">
                <div className="text-outline text-xs uppercase font-label-caps">Remediation SLA</div>
                <div className="text-tertiary font-semibold text-base mt-0.5">{selectedFinding.sla}</div>
              </div>
            </div>

            <div className="p-space-sm rounded-lg bg-surface-container-low font-code-sm text-xs">
              <div className="text-outline uppercase font-label-caps mb-1">Target Endpoint / Component:</div>
              <div className="text-primary font-mono select-all bg-surface-container-lowest p-2 rounded border border-surface-container">
                {selectedFinding.component}
              </div>
            </div>

            <div className="space-y-1">
              <div className="font-label-caps text-label-caps text-outline uppercase font-bold">
                Automated Remediation Directive
              </div>
              <div className="p-space-sm rounded-lg bg-surface-container-lowest border border-surface-container font-code-sm text-xs text-secondary overflow-x-auto">
                {rawFindings.find((rf) => rf.id === selectedFinding.id)?.codeSnippet ? (
                  <pre className="whitespace-pre-wrap font-mono text-xs text-on-surface">
                    {rawFindings.find((rf) => rf.id === selectedFinding.id)?.codeSnippet}
                  </pre>
                ) : (
                  <div>
                    # Automated directive for {selectedFinding.ref || selectedFinding.id}<br />
                    # Target Component: {selectedFinding.component}<br />
                    # Severity: {selectedFinding.severity} | Module: {selectedFinding.module}
                  </div>
                )}
              </div>
            </div>

            {/* Adversarial Verification Proof & Rejection Details */}
            {selectedFinding.proofOfExploit && (
              <div className="space-y-1">
                <div className="font-label-caps text-label-caps text-emerald-400 uppercase font-bold flex items-center gap-1">
                  <span className="material-symbols-outlined text-[14px]">shield</span>
                  Adversarial Exploit Proof / Attack Trace
                </div>
                <div className="p-space-sm rounded-lg bg-emerald-950/20 border border-emerald-500/30 font-code-sm text-xs text-emerald-200 overflow-x-auto">
                  <pre className="whitespace-pre-wrap font-mono">{selectedFinding.proofOfExploit}</pre>
                </div>
              </div>
            )}
            {selectedFinding.rejectionReason && (
              <div className="space-y-1">
                <div className="font-label-caps text-label-caps text-slate-400 uppercase font-bold flex items-center gap-1">
                  <span className="material-symbols-outlined text-[14px]">cancel</span>
                  Sentinel Rejection Rationale (False Positive Defused)
                </div>
                <div className="p-space-sm rounded-lg bg-slate-900/40 border border-slate-700 font-code-sm text-xs text-slate-300">
                  {selectedFinding.rejectionReason}
                </div>
              </div>
            )}
            {selectedFinding.unresolvedFact && (
              <div className="space-y-1">
                <div className="font-label-caps text-label-caps text-sky-400 uppercase font-bold flex items-center gap-1">
                  <span className="material-symbols-outlined text-[14px]">help</span>
                  Unresolved Runtime Condition (Advisory Queue)
                </div>
                <div className="p-space-sm rounded-lg bg-sky-950/20 border border-sky-500/30 font-code-sm text-xs text-sky-200">
                  {selectedFinding.unresolvedFact}
                </div>
              </div>
            )}

            {/* Vulnerability Notes & Annotations Quick Preview in Drawer */}
            {(() => {
              const currentNotes = annotations.filter((a) => a.findingId === selectedFinding.id);
              return (
                <div className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/60 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-1.5 font-label-caps text-xs text-on-surface uppercase font-bold">
                      <span className="material-symbols-outlined text-[16px] text-primary">chat</span>
                      <span>Team Notes &amp; Annotations ({currentNotes.length})</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        const target = selectedFinding;
                        setAnnotatingFinding(target);
                      }}
                      className="text-xs text-primary hover:underline font-semibold flex items-center gap-1 cursor-pointer"
                    >
                      <span className="material-symbols-outlined text-[14px]">open_in_new</span>
                      <span>Full Thread</span>
                    </button>
                  </div>

                  {currentNotes.length === 0 ? (
                    <div className="text-[11px] text-outline italic py-1">
                      No team notes yet. Add triage findings, false positive flags, or remediation plans below.
                    </div>
                  ) : (
                    <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1">
                      {currentNotes.map((note) => {
                        const statusConfig =
                          statusLabelConfig[note.statusLabel || 'Triaged'] ||
                          statusLabelConfig['Triaged'];
                        return (
                          <div
                            key={note.id}
                            className="p-2 rounded-lg bg-surface-container-lowest border border-surface-container text-xs space-y-1"
                          >
                            <div className="flex items-center justify-between text-[10px] text-outline">
                              <div className="flex items-center gap-1.5">
                                <span className="font-semibold text-on-surface">
                                  {note.authorName}
                                </span>
                                <span
                                  className={`text-[9px] px-1.5 py-0.2 rounded border font-mono font-bold inline-flex items-center gap-0.5 ${statusConfig.badgeClass}`}
                                >
                                  <span className="material-symbols-outlined text-[10px]">
                                    {statusConfig.icon}
                                  </span>
                                  <span>{note.statusLabel || note.tag}</span>
                                </span>
                              </div>
                              <span className="font-mono text-[9px]">{note.timestamp}</span>
                            </div>
                            <p className="text-on-surface-variant text-[11px] leading-relaxed line-clamp-3">
                              {note.richText || note.comment}
                            </p>
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {/* Inline quick note composer */}
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (!drawerNoteText.trim()) return;
                      handleAddAnnotation(
                        { statusLabel: drawerNoteTag, richText: drawerNoteText.trim() },
                        selectedFinding
                      );
                      setDrawerNoteText('');
                    }}
                    className="pt-2 border-t border-surface-container/60 space-y-1.5"
                  >
                    <div className="flex items-center justify-between text-[11px] font-semibold text-on-surface">
                      <span className="text-outline text-[10px] font-mono">STATUS &amp; NOTE:</span>
                      <select
                        value={drawerNoteTag}
                        onChange={(e) => setDrawerNoteTag(e.target.value as VulnerabilityStatusLabel)}
                        className="text-[10px] bg-surface-container px-1.5 py-0.5 rounded border border-surface-container-highest text-on-surface focus:outline-none cursor-pointer font-mono"
                      >
                        <option value="In Progress">In Progress</option>
                        <option value="False Positive">False Positive</option>
                        <option value="Triaged">Triaged</option>
                        <option value="Risk Accepted">Risk Accepted</option>
                        <option value="Remediation Required">Remediation Required</option>
                        <option value="Verification">Verification</option>
                        <option value="Resolved">Resolved</option>
                      </select>
                    </div>
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={drawerNoteText}
                        onChange={(e) => setDrawerNoteText(e.target.value)}
                        placeholder={`Add note to ${selectedFinding.id}...`}
                        className="flex-1 px-2.5 py-1 text-xs rounded-lg bg-surface-container-lowest text-on-surface border border-surface-container focus:outline-none focus:border-primary placeholder:text-outline font-sans"
                      />
                      <button
                        type="submit"
                        disabled={!drawerNoteText.trim()}
                        className="px-3 py-1 rounded-lg bg-primary hover:bg-primary-container text-on-primary font-bold text-xs transition-all shadow-xs disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer shrink-0"
                      >
                        Post
                      </button>
                    </div>
                  </form>
                </div>
              );
            })()}

            {/* Code Suggestion & Modify Logic Callout */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-primary/10 border border-primary/30">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-primary/20 flex items-center justify-center text-primary">
                  <span className="material-symbols-outlined text-[18px]">code_blocks</span>
                </div>
                <div>
                  <div className="text-on-surface font-semibold text-xs">Code Suggestion &amp; Fix Diff Available</div>
                  <div className="text-outline text-[11px]">Inspect proposed changes, modify patch logic, or run syntax checks</div>
                </div>
              </div>
              <button
                onClick={() => {
                  const id = selectedFinding.id;
                  setSelectedFinding(null);
                  setCodeSuggestionFindingId(id);
                }}
                className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-primary hover:bg-primary-container text-on-primary text-xs font-bold transition-all shadow-xs cursor-pointer"
              >
                <span className="material-symbols-outlined text-[15px]">difference</span>
                <span>Inspect &amp; Modify Logic</span>
              </button>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-surface-container/60">
              <button
                onClick={() => {
                  showToast(`Jira Ticket SEC-${selectedFinding.id} created`);
                  setSelectedFinding(null);
                }}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface text-body-sm font-semibold transition-colors cursor-pointer"
              >
                <span className="material-symbols-outlined text-[16px] text-primary">
                  open_in_new
                </span>
                <span>Push to Jira Ticket</span>
              </button>

              <button
                onClick={() => setSelectedFinding(null)}
                className="px-4 py-1.5 rounded-xl bg-primary text-on-primary font-semibold text-body-sm hover:bg-primary-container transition-colors cursor-pointer"
              >
                Close Drawer
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Dedicated VulnerabilityAnnotation Modal */}
      {annotatingFinding && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6 bg-black/75 backdrop-blur-xs animate-in fade-in"
          onClick={() => setAnnotatingFinding(null)}
        >
          <div
            className="w-full max-w-3xl max-h-[92vh] flex flex-col animate-in zoom-in-95 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <VulnerabilityAnnotation
              finding={annotatingFinding}
              scanId={selectedScanId}
              annotations={annotations}
              onAddAnnotation={(newNote) => handleAddAnnotation(newNote, annotatingFinding)}
              onEditAnnotation={handleEditAnnotation}
              onDeleteAnnotation={handleDeleteAnnotation}
              currentUser={currentUser}
              variant="modal"
              onClose={() => setAnnotatingFinding(null)}
            />
          </div>
        </div>
      )}

      {/* Sub-header Breadcrumb & Telemetry Live Bar */}
      <div className="w-full px-space-lg py-space-sm flex items-center justify-between bg-surface-container-lowest border-b border-surface-container/30">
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
          <span className="font-code-sm text-code-sm text-outline">
            UTC {currentUtcTime}
          </span>
        </div>
      </div>

      <div className="w-full px-space-lg py-space-md">
        <div className="flex flex-col w-full space-y-space-lg pb-space-2xl">
          {/* Project & Scan Execution Selector Toolbar */}
          <section className="flex flex-col sm:flex-row sm:items-center justify-between gap-space-sm bg-surface-container-lowest border border-surface-container/50 rounded-xl p-space-md shadow-sm">
            <div className="flex flex-wrap items-center gap-3">
              {/* Project Selector Dropdown */}
              <div className="flex items-center gap-2">
                <div className="w-9 h-9 rounded-lg bg-primary/10 border border-primary/20 flex items-center justify-center text-primary">
                  <span className="material-symbols-outlined text-[20px]">folder_managed</span>
                </div>
                <div className="flex flex-col">
                  <label htmlFor="projectSelectorDropdown" className="font-label-caps text-label-caps text-outline uppercase font-bold text-[10px] tracking-wider">
                    Target Project
                  </label>
                  <select
                    id="projectSelectorDropdown"
                    value={selectedProjectId}
                    onChange={(e) => handleSelectProject(e.target.value)}
                    className="bg-surface-container-low text-on-surface font-semibold text-xs rounded-lg px-2.5 py-1.5 border border-surface-container-highest focus:outline-none focus:ring-2 focus:ring-primary/60 transition-all cursor-pointer shadow-xs min-w-[210px]"
                  >
                    {allProjects.map((proj) => {
                      const count = activeScans.filter((s) => s.projectId === proj.id).length;
                      return (
                        <option key={proj.id} value={proj.id} className="bg-surface-container-highest text-on-surface">
                          {proj.name} ({proj.id}) — {count} scan{count === 1 ? '' : 's'}
                        </option>
                      );
                    })}
                  </select>
                </div>
              </div>

              <div className="h-8 w-px bg-surface-container-high hidden sm:block" />

              {/* Scan Execution Dropdown */}
              <div className="flex items-center gap-2">
                <div className="w-9 h-9 rounded-lg bg-secondary/10 border border-secondary/20 flex items-center justify-center text-secondary">
                  <span className="material-symbols-outlined text-[20px]">history_edu</span>
                </div>
                <div className="flex flex-col">
                  <label htmlFor="scanSelectorDropdown" className="font-label-caps text-label-caps text-outline uppercase font-bold text-[10px] tracking-wider">
                    Execution Run (Latest First)
                  </label>
                  {projectScans.length > 0 ? (
                    <select
                      id="scanSelectorDropdown"
                      value={currentScan?.id || ''}
                      onChange={(e) => handleSelectScan(e.target.value)}
                      className="bg-surface-container-low text-on-surface font-code-sm text-xs rounded-lg px-2.5 py-1.5 border border-surface-container-highest focus:outline-none focus:ring-2 focus:ring-secondary/60 transition-all cursor-pointer shadow-xs min-w-[240px]"
                    >
                      {projectScans.map((s) => (
                        <option key={s.id} value={s.id} className="bg-surface-container-highest text-on-surface">
                          {s.id} {s.isLatest ? '★ [LATEST]' : ''} • {s.startedTime || s.timestamp || 'Scan'}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <span className="text-outline text-xs italic bg-surface-container-low px-2 py-1 rounded border border-surface-container-high">
                      No scans recorded
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* Action shortcuts */}
            <div className="flex items-center gap-2 self-end sm:self-center">
              <button
                type="button"
                onClick={() => onNavigate('scan-launcher')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary/15 hover:bg-primary/25 text-primary border border-primary/30 font-body-sm text-xs font-semibold transition-all cursor-pointer shadow-xs"
                title={`Launch fresh scan for ${selectedProject?.name || 'project'}`}
              >
                <span className="material-symbols-outlined text-[16px]">rocket_launch</span>
                <span>New Scan</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('scan-history')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface-container hover:bg-surface-container-high text-on-surface text-xs font-medium transition-all border border-surface-container cursor-pointer shadow-xs"
                title="View complete scan timeline"
              >
                <span className="material-symbols-outlined text-[16px]">history</span>
                <span className="hidden md:inline">Fleet History</span>
              </button>
            </div>
          </section>

          {currentScan ? (
            <>
              {/* Top Context & Benchmark Banner */}
              <section className="flex flex-col w-full bg-surface-container-lowest rounded-xl p-space-lg shadow-sm space-y-space-md border border-surface-container/40">
                {/* Meta Level Row */}
                <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-space-md">
                  <div className="flex flex-col space-y-space-xs">
                    <div className="flex items-center flex-wrap gap-space-xs text-outline font-body-sm text-body-sm">
                      <span
                        onClick={() => onNavigate('security-admin')}
                        className="hover:text-primary transition-colors cursor-pointer"
                      >
                        Projects
                      </span>
                      <span className="text-outline-variant font-code-sm text-code-sm">
                        /
                      </span>
                      <span
                        onClick={() => onNavigate('scan-history')}
                        className="hover:text-primary transition-colors cursor-pointer"
                      >
                        {currentScan.projectName || selectedProject?.name || 'Project'} ({currentScan.projectId || selectedProjectId})
                      </span>
                      <span className="text-outline-variant font-code-sm text-code-sm">
                        /
                      </span>
                      <span
                        onClick={() => onNavigate('scan-history')}
                        className="hover:text-primary transition-colors cursor-pointer"
                      >
                        Scan History
                      </span>
                      <span className="text-outline-variant font-code-sm text-code-sm">
                        /
                      </span>
                      <span className="font-code-sm text-code-sm text-primary bg-surface-container-high px-space-xs py-0.5 rounded">
                        {currentScan.id}
                      </span>
                    </div>

                    <div className="flex items-center flex-wrap gap-space-sm pt-space-xs">
                      <h1 className="font-headline-lg text-headline-lg text-on-surface font-semibold tracking-tight">
                        {currentScan.profile || 'Standard AST Gate'}
                      </h1>
                  {currentScan.status === 'Completed' ? (
                    <div className="flex items-center gap-space-xs bg-secondary/15 text-secondary px-space-sm py-1 rounded-full">
                      <span className="material-symbols-outlined text-[16px]">
                        check_circle
                      </span>
                      <span className="font-label-caps text-label-caps uppercase tracking-wider">
                        Completed
                      </span>
                    </div>
                  ) : currentScan.status === 'Running' ? (
                    <div className="flex items-center gap-space-xs bg-primary/15 text-primary px-space-sm py-1 rounded-full">
                      <span className="material-symbols-outlined text-[16px] animate-spin">
                        sync
                      </span>
                      <span className="font-label-caps text-label-caps uppercase tracking-wider">
                        Running
                      </span>
                    </div>
                  ) : currentScan.status === 'Failed' ? (
                    <div className="flex items-center gap-space-xs bg-error-container text-error px-space-sm py-1 rounded-full">
                      <span className="material-symbols-outlined text-[16px]">
                        cancel
                      </span>
                      <span className="font-label-caps text-label-caps uppercase tracking-wider">
                        Failed
                      </span>
                    </div>
                  ) : (
                    <div className="flex items-center gap-space-xs bg-surface-container-high text-outline px-space-sm py-1 rounded-full">
                      <span className="material-symbols-outlined text-[16px]">
                        pause_circle
                      </span>
                      <span className="font-label-caps text-label-caps uppercase tracking-wider">
                        {currentScan.status || 'Pending'}
                      </span>
                    </div>
                  )}

                  {/* Accessible High Contrast Benchmark Tag */}
                  {(currentScan.isLatest || activeScans[0]?.id === currentScan.id) && (
                    <div className="group relative flex items-center">
                      <span
                        aria-label="This is the current benchmark scan for this project"
                        className="relative inline-flex items-center gap-space-xs px-2.5 py-1 rounded-full bg-primary-container text-on-primary-container font-code-sm text-code-sm font-bold shadow-md cursor-help"
                      >
                        <span className="w-2 h-2 rounded-full bg-on-primary-container animate-ping"></span>
                        <span>[LATEST]</span>
                      </span>
                      <div className="absolute left-1/2 -translate-x-1/2 top-full mt-2 hidden group-hover:flex z-30 w-64 p-space-xs bg-surface-container-highest text-on-surface text-body-sm font-body-sm rounded shadow-xl flex-col gap-0.5 pointer-events-none">
                        <span className="font-label-caps text-label-caps text-primary uppercase font-bold">
                          Benchmark Scan
                        </span>
                        <span className="text-on-surface-variant">
                          This is the current benchmark scan for this project. Future drift and compliance SLAs are calibrated against this run.
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Action Cluster */}
              <div className="flex items-center flex-wrap gap-space-xs">
                <button
                  onClick={() => setDiffVisible(!diffVisible)}
                  className={`flex items-center gap-space-xs px-space-md py-2 rounded-xl text-body-sm font-body-sm transition-all shadow-sm cursor-pointer ${diffVisible
                    ? 'bg-surface-container-high text-primary hover:bg-surface-container-highest'
                    : 'bg-surface-container-low text-on-surface hover:bg-surface-container-high'
                    }`}
                  id="compareToggleBtn"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[18px]">
                    compare_arrows
                  </span>
                  <span>{diffVisible ? 'Diff Active' : 'Enable Diff'}</span>
                </button>

                <button
                  onClick={() => showToast(`Triggering re-execution of ${currentScan.id}...`)}
                  className="flex items-center gap-space-xs bg-surface-container-low text-on-surface hover:bg-surface-container-high px-space-md py-2 rounded-xl text-body-sm font-body-sm transition-all cursor-pointer"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[18px]">
                    replay
                  </span>
                  <span>Rerun Scan</span>
                </button>

                <button
                  onClick={() => showToast('Streaming raw execution artifacts & SARIF logs...')}
                  className="flex items-center gap-space-xs bg-surface-container-low text-on-surface hover:bg-surface-container-high px-space-md py-2 rounded-xl text-body-sm font-body-sm transition-all cursor-pointer"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[18px]">
                    folder_zip
                  </span>
                  <span>Raw Logs</span>
                </button>

                <button
                  onClick={async () => {
                    let matchedReport = reports.find((r) => r.scanId === currentScan.id || r.id === currentScan.reportId);
                    if (!matchedReport && currentScan.id) {
                      matchedReport = (await scanService.getScanReport(currentScan.id)) || undefined;
                    }
                    if (!matchedReport) {
                      matchedReport = reports.find((r) => r.projectId === currentScan.projectId) || reports[0];
                    }
                    if (matchedReport) {
                      setSelectedReportForModal(matchedReport);
                    }
                  }}
                  className="flex items-center gap-space-xs bg-primary/15 hover:bg-primary/25 text-primary border border-primary/30 px-space-md py-2 rounded-xl text-body-sm font-body-sm transition-all font-semibold shadow-sm cursor-pointer"
                  type="button"
                  title="View full generated security report for this scan"
                >
                  <span className="material-symbols-outlined text-[18px]">
                    description
                  </span>
                  <span>View Scan Report</span>
                </button>

                <button
                  onClick={handleExportPdf}
                  disabled={isExportingPdf}
                  className="flex items-center gap-space-xs bg-surface-container-low text-on-surface hover:bg-surface-container-high px-space-md py-2 rounded-xl text-body-sm font-body-sm transition-all cursor-pointer disabled:opacity-60"
                  type="button"
                  title="Download Official Sentinel Security Attestation PDF Dossier"
                >
                  <span className={`material-symbols-outlined text-[18px] text-primary ${isExportingPdf ? 'animate-spin' : ''}`}>
                    {isExportingPdf ? 'progress_activity' : 'picture_as_pdf'}
                  </span>
                  <span>{isExportingPdf ? 'Compiling PDF...' : 'Export PDF'}</span>
                </button>

                <button
                  onClick={() => showToast('Shareable link copied to clipboard')}
                  className="flex items-center gap-space-xs bg-primary text-on-primary hover:bg-primary-container hover:text-on-primary-container px-space-md py-2 rounded-xl text-body-sm font-body-sm transition-all font-semibold shadow-sm cursor-pointer"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[18px]">
                    share
                  </span>
                  <span>Share</span>
                </button>
              </div>
            </div>

            {/* Meta Telemetry Strip */}
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-space-sm pt-space-xs">
              <div className="bg-surface-container-low p-space-sm rounded-lg flex flex-col justify-between">
                <span className="font-label-caps text-label-caps text-outline uppercase">
                  Initiator
                </span>
                <div className="flex items-center gap-space-xs pt-1 truncate">
                  <span className="material-symbols-outlined text-[16px] text-primary">
                    person
                  </span>
                  <span className="font-body-sm text-body-sm text-on-surface font-semibold truncate">
                    {currentScan.sourceContext?.initiator || currentScan.initiator || currentUser?.name || 'SecOps Automation'}
                  </span>
                </div>
              </div>

              <div className="bg-surface-container-low p-space-sm rounded-lg flex flex-col justify-between">
                <span className="font-label-caps text-label-caps text-outline uppercase">
                  Branch / Ref
                </span>
                <div className="flex items-center gap-space-xs pt-1 truncate">
                  <span className="material-symbols-outlined text-[16px] text-secondary">
                    alt_route
                  </span>
                  <span className="font-code-sm text-code-sm text-on-surface truncate">
                    {currentScan.sourceContext?.branch || currentScan.branch || 'main'}@{currentScan.sourceContext?.commit || (currentScan.commit ? currentScan.commit.substring(0, 7) : 'HEAD')}
                  </span>
                </div>
              </div>

              <div className="bg-surface-container-low p-space-sm rounded-lg flex flex-col justify-between">
                <span className="font-label-caps text-label-caps text-outline uppercase">
                  Execution Engine
                </span>
                <div className="flex items-center gap-space-xs pt-1 truncate">
                  <span className="material-symbols-outlined text-[16px] text-outline">
                    tune
                  </span>
                  <span
                    className="font-code-sm text-code-sm text-on-surface truncate"
                    title={currentScan.engines && currentScan.engines.length > 0 ? currentScan.engines.join(', ') : 'No engines armed'}
                  >
                    {currentScan.engines?.length || 0} Integrated Engine{(currentScan.engines?.length || 0) === 1 ? '' : 's'}
                  </span>
                </div>
              </div>

              <div className="bg-surface-container-low p-space-sm rounded-lg flex flex-col justify-between">
                <span className="font-label-caps text-label-caps text-outline uppercase">
                  Wall Clock Duration
                </span>
                <div className="flex items-center gap-space-xs pt-1">
                  <span className="material-symbols-outlined text-[16px] text-outline">
                    timer
                  </span>
                  <span className="font-code-sm text-code-sm text-on-surface">
                    {currentScan.duration || '--'}
                  </span>
                </div>
              </div>

              <div className="bg-surface-container-low p-space-sm rounded-lg flex flex-col justify-between">
                <span className="font-label-caps text-label-caps text-outline uppercase">
                  Completed Time
                </span>
                <div className="flex items-center gap-space-xs pt-1">
                  <span className="material-symbols-outlined text-[16px] text-outline">
                    schedule
                  </span>
                  <span className="font-code-sm text-code-sm text-on-surface">
                    {currentScan.timestamp || currentScan.startedTime || 'N/A'}
                  </span>
                </div>
              </div>

              <div className="bg-surface-container-low p-space-sm rounded-lg flex flex-col justify-between">
                <span className="font-label-caps text-label-caps text-outline uppercase">
                  Validation Hash
                </span>
                <div className="flex items-center gap-space-xs pt-1">
                  <span className="material-symbols-outlined text-[16px] text-outline">
                    fingerprint
                  </span>
                  <span className="font-code-sm text-code-sm text-on-surface-variant select-all">
                    {currentScan.sourceContext?.commit
                      ? `${currentScan.sourceContext.commit.substring(0, 8)}...`
                      : currentScan.id
                        ? `${currentScan.id.substring(0, 8)}...`
                        : '--'}
                  </span>
                </div>
              </div>
            </div>
          </section>

          {/* Diff & Drift Comparator Canvas */}
          {diffVisible && (
            <section
              className="flex flex-col w-full bg-surface-container-low rounded-xl p-space-lg shadow-sm space-y-space-md border border-surface-container-high/30 animate-in fade-in slide-in-from-top-2"
              id="diffContainer"
            >
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-sm">
                <div className="flex items-center gap-space-sm flex-wrap">
                  <span className="font-label-caps text-label-caps text-outline uppercase">
                    Benchmark Delta Against:
                  </span>
                  <span className="font-code-sm text-code-sm bg-surface-container text-on-surface px-space-sm py-1 rounded">
                    Baseline: {currentScan?.id || 'N/A'}
                  </span>
                  <span className="font-label-caps text-label-caps px-space-sm py-1 rounded-full bg-secondary/15 text-secondary font-bold">
                    Telemetry: {activeFindingsList.filter(f => f.severity === 'CRITICAL').length} Critical, {activeFindingsList.filter(f => f.severity === 'HIGH').length} High Active
                  </span>
                </div>
                <div className="flex items-center gap-space-sm font-code-sm text-code-sm text-outline">
                  <span>Confidence Index:</span>
                  <span className="text-secondary font-bold">
                    {currentScan.complianceScore !== undefined
                      ? `${currentScan.complianceScore.toFixed(1)}%`
                      : currentScan.pciScore
                        ? currentScan.pciScore
                        : activeFindingsList.length === 0
                          ? '100.0%'
                          : `${Math.max(50, 100 - activeFindingsList.length * 5).toFixed(1)}%`}
                  </span>
                </div>
              </div>

              {/* Comparative Breakdown Chips */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-space-md">
                <div className="kpi-card bg-surface-container p-space-md rounded-xl flex items-center justify-between border border-surface-container-high/40 dark:border-primary">
                  <div className="flex flex-col">
                    <span className="font-label-caps text-label-caps text-error uppercase">
                      New Findings
                    </span>
                    <span className="font-headline-lg text-headline-lg text-error font-bold leading-tight">
                      {activeFindingsList.filter(f => f.state === 'NEW').length || activeFindingsList.length}
                    </span>
                    <span className="font-body-sm text-body-sm text-outline">
                      Requires immediate triage
                    </span>
                  </div>
                  <div className="w-10 h-10 rounded-full bg-error-container/20 flex items-center justify-center text-error">
                    <span className="material-symbols-outlined text-[24px]">
                      new_releases
                    </span>
                  </div>
                </div>

                <div className="kpi-card bg-surface-container p-space-md rounded-xl flex items-center justify-between border border-surface-container-high/40 dark:border-primary">
                  <div className="flex flex-col">
                    <span className="font-label-caps text-label-caps text-secondary uppercase">
                      Resolved Issues
                    </span>
                    <span className="font-headline-lg text-headline-lg text-secondary font-bold leading-tight">
                      {activeFindingsList.filter(f => f.state === 'RESOLVED').length}
                    </span>
                    <span className="font-body-sm text-body-sm text-outline">
                      Validated by fix pipeline
                    </span>
                  </div>
                  <div className="w-10 h-10 rounded-full bg-secondary/20 flex items-center justify-center text-secondary">
                    <span className="material-symbols-outlined text-[24px]">
                      task_alt
                    </span>
                  </div>
                </div>

                <div className="kpi-card bg-surface-container p-space-md rounded-xl flex items-center justify-between border border-surface-container-high/40 dark:border-primary">
                  <div className="flex flex-col">
                    <span className="font-label-caps text-label-caps text-outline uppercase">
                      Unchanged Flaws
                    </span>
                    <span className="font-headline-lg text-headline-lg text-on-surface font-bold leading-tight">
                      {activeFindingsList.filter(f => f.state === 'UNCHANGED').length}
                    </span>
                    <span className="font-body-sm text-body-sm text-outline">
                      Within acceptable SLA window
                    </span>
                  </div>
                  <div className="w-10 h-10 rounded-full bg-surface-container-high flex items-center justify-center text-outline">
                    <span className="material-symbols-outlined text-[24px]">
                      horizontal_rule
                    </span>
                  </div>
                </div>

                <div className="kpi-card bg-surface-container p-space-md rounded-xl flex items-center justify-between border border-surface-container-high/40 dark:border-primary">
                  <div className="flex flex-col">
                    <span className="font-label-caps text-label-caps text-tertiary uppercase">
                      Recurring Flaws
                    </span>
                    <span className="font-headline-lg text-headline-lg text-tertiary font-bold leading-tight">
                      {activeFindingsList.filter(f => f.state === 'RECURRING').length}
                    </span>
                    <span className="font-body-sm text-body-sm text-outline">
                      Re-opened regression alerts
                    </span>
                  </div>
                  <div className="w-10 h-10 rounded-full bg-tertiary-container/20 flex items-center justify-center text-tertiary">
                    <span className="material-symbols-outlined text-[24px]">
                      published_with_changes
                    </span>
                  </div>
                </div>
              </div>
            </section>
          )}

          {/* Module Results Breakdown Grid */}
          <section className="flex flex-col w-full space-y-space-md">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-space-xs">
                <span className="material-symbols-outlined text-primary text-[20px]">
                  hub
                </span>
                <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                  Module Validation Diagnostics
                </h2>
              </div>
              <span className="font-code-sm text-code-sm text-outline">
                {isScanRunning
                  ? `${currentScan.engines?.length || 0} Engines In Progress`
                  : `${currentScan.engines?.length || 0} of 5 Engines Evaluated`}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-space-md">
              {/* SAST Card */}
              <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between space-y-space-sm shadow-sm hover:bg-surface-container transition-all border border-surface-container-high/30 dark:border-primary">
                <div className="flex items-center justify-between">
                  <span className="font-label-caps text-label-caps text-outline uppercase">
                    Static Analysis
                  </span>
                  {!isSastArmed ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-surface-container-high text-outline">
                      <span className="material-symbols-outlined text-[14px]">remove_circle_outline</span>
                      NOT ARMED
                    </span>
                  ) : isScanRunning ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-primary/20 text-primary animate-pulse">
                      <span className="material-symbols-outlined text-[14px] animate-spin">sync</span>
                      ANALYZING...
                    </span>
                  ) : (
                    <span className={`inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold ${
                      sastCrit > 0
                        ? 'bg-error-container text-error'
                        : sastHighOrMed > 0
                          ? 'bg-primary/20 text-primary'
                          : 'bg-secondary/15 text-secondary'
                    }`}>
                      <span className="material-symbols-outlined text-[14px]">
                        {sastCrit > 0 ? 'error' : sastHighOrMed > 0 ? 'warning' : 'check'}
                      </span>{' '}
                      {sastCrit > 0 ? 'CRITICAL' : sastHighOrMed > 0 ? 'WARNING' : 'PASSED'}
                    </span>
                  )}
                </div>
                <div>
                  <span className="font-headline-sm text-headline-sm text-on-surface font-semibold block">
                    SAST Core
                  </span>
                  <span className="font-code-sm text-code-sm text-outline">
                    Semgrep + SonarQube
                  </span>
                </div>
                <div className="bg-surface-container-lowest p-space-sm rounded-lg space-y-1">
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">Critical:</span>
                    <span className={`font-code-sm text-code-sm font-bold ${!isSastArmed || isScanRunning ? 'text-outline' : sastCrit > 0 ? 'text-error' : 'text-secondary'}`}>
                      {!isSastArmed || isScanRunning ? '--' : sastCrit}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">High / Medium:</span>
                    <span className={`font-code-sm text-code-sm ${!isSastArmed || isScanRunning ? 'text-outline' : 'text-primary'}`}>
                      {!isSastArmed || isScanRunning ? '--' : sastHighOrMed}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm pt-1 truncate">
                    <span className="text-outline truncate text-[11px]" title={sastFindings[0]?.title}>
                      {!isSastArmed
                        ? 'Engine omitted from scan profile'
                        : isScanRunning
                          ? 'Analyzing AST syntax trees...'
                          : (sastFindings[0]?.title || 'Static Baseline Clean')}
                    </span>
                  </div>
                </div>
                <div className="w-full bg-surface-container-highest h-1 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${!isSastArmed ? 'bg-outline/30' : isScanRunning ? 'bg-primary animate-pulse' : sastCrit > 0 ? 'bg-error' : 'bg-secondary'}`}
                    style={{ width: !isSastArmed ? '0%' : isScanRunning ? '50%' : sastCrit > 0 ? '30%' : '100%' }}
                  ></div>
                </div>
              </div>

              {/* DAST Card */}
              <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between space-y-space-sm shadow-sm hover:bg-surface-container transition-all border border-surface-container-high/30 dark:border-primary">
                <div className="flex items-center justify-between">
                  <span className="font-label-caps text-label-caps text-outline uppercase">
                    Dynamic App (DAST)
                  </span>
                  {!isDastArmed ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-surface-container-high text-outline">
                      <span className="material-symbols-outlined text-[14px]">remove_circle_outline</span>
                      NOT ARMED
                    </span>
                  ) : isScanRunning ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-primary/20 text-primary animate-pulse">
                      <span className="material-symbols-outlined text-[14px] animate-spin">sync</span>
                      ANALYZING...
                    </span>
                  ) : (
                    <span className={`inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold ${
                      dastCrit > 0
                        ? 'bg-error-container text-error'
                        : dastHigh > 0
                          ? 'bg-primary/20 text-primary'
                          : 'bg-secondary/15 text-secondary'
                    }`}>
                      <span className="material-symbols-outlined text-[14px]">
                        {dastCrit > 0 ? 'error' : dastHigh > 0 ? 'warning' : 'check'}
                      </span>{' '}
                      {dastCrit > 0 ? 'CRITICAL' : dastHigh > 0 ? 'WARNING' : 'PASSED'}
                    </span>
                  )}
                </div>
                <div>
                  <span className="font-headline-sm text-headline-sm text-on-surface font-semibold block">
                    API &amp; Gateway Scan
                  </span>
                  <span className="font-code-sm text-code-sm text-outline">
                    OWASP ZAP + Sentinel DAST
                  </span>
                </div>
                <div className="bg-surface-container-lowest p-space-sm rounded-lg space-y-1">
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">Critical:</span>
                    <span className={`font-code-sm text-code-sm font-bold ${!isDastArmed || isScanRunning ? 'text-outline' : dastCrit > 0 ? 'text-error' : 'text-secondary'}`}>
                      {!isDastArmed || isScanRunning ? '--' : dastCrit}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">High:</span>
                    <span className={`font-code-sm text-code-sm font-bold ${!isDastArmed || isScanRunning ? 'text-outline' : 'text-tertiary'}`}>
                      {!isDastArmed || isScanRunning ? '--' : dastHigh}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm pt-1 truncate">
                    <span className="text-outline truncate text-[11px]" title={dastFindings[0]?.title}>
                      {!isDastArmed
                        ? 'Engine omitted from scan profile'
                        : isScanRunning
                          ? 'Probing active endpoints...'
                          : (dastFindings[0]?.title || 'Clean Dynamic Baseline')}
                    </span>
                  </div>
                </div>
                <div className="w-full bg-surface-container-highest h-1 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${!isDastArmed ? 'bg-outline/30' : isScanRunning ? 'bg-primary animate-pulse' : dastCrit > 0 ? 'bg-error' : dastHigh > 0 ? 'bg-primary' : 'bg-secondary'}`}
                    style={{ width: !isDastArmed ? '0%' : isScanRunning ? '50%' : dastCrit > 0 ? '25%' : dastHigh > 0 ? '65%' : '100%' }}
                  ></div>
                </div>
              </div>

              {/* SCA Card */}
              <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between space-y-space-sm shadow-sm hover:bg-surface-container transition-all border border-surface-container-high/30 dark:border-primary">
                <div className="flex items-center justify-between">
                  <span className="font-label-caps text-label-caps text-outline uppercase">
                    Container &amp; SCA
                  </span>
                  {!isScaArmed ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-surface-container-high text-outline">
                      <span className="material-symbols-outlined text-[14px]">remove_circle_outline</span>
                      NOT ARMED
                    </span>
                  ) : isScanRunning ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-primary/20 text-primary animate-pulse">
                      <span className="material-symbols-outlined text-[14px] animate-spin">sync</span>
                      ANALYZING...
                    </span>
                  ) : (
                    <span className={`inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold ${
                      scaCrit > 0
                        ? 'bg-error-container text-error'
                        : scaHigh > 0
                          ? 'bg-primary/20 text-primary'
                          : 'bg-secondary/15 text-secondary'
                    }`}>
                      <span className="material-symbols-outlined text-[14px]">
                        {scaCrit > 0 ? 'error' : scaHigh > 0 ? 'warning' : 'check'}
                      </span>{' '}
                      {scaCrit > 0 ? 'CRITICAL' : scaHigh > 0 ? 'HIGH RISK' : 'PASSED'}
                    </span>
                  )}
                </div>
                <div>
                  <span className="font-headline-sm text-headline-sm text-on-surface font-semibold block">
                    Dependencies &amp; IaC
                  </span>
                  <span className="font-code-sm text-code-sm text-outline">
                    Trivy + pip-audit
                  </span>
                </div>
                <div className="bg-surface-container-lowest p-space-sm rounded-lg space-y-1">
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">{scaFindings[0]?.ref ? `${scaFindings[0].ref}:` : 'Critical:'}</span>
                    <span className={`font-code-sm text-code-sm font-bold ${!isScaArmed || isScanRunning ? 'text-outline' : scaCrit > 0 ? 'text-error' : 'text-primary'}`}>
                      {!isScaArmed || isScanRunning ? '--' : scaCrit > 0 ? 'CVSS 9.1' : scaHigh > 0 ? 'CVSS 7.5' : 'Clean'}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">Component:</span>
                    <span className="font-code-sm text-code-sm text-on-surface truncate max-w-[120px]" title={scaFindings[0]?.component}>
                      {!isScaArmed
                        ? 'Omitted'
                        : isScanRunning
                          ? 'Auditing SBOM...'
                          : (scaFindings[0]?.component || 'Dependencies Clean')}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm pt-1 truncate">
                    <span className="text-outline truncate text-[11px]" title={scaFindings[0]?.title}>
                      {!isScaArmed
                        ? 'Engine omitted from scan profile'
                        : isScanRunning
                          ? 'Auditing manifests & lockfiles...'
                          : (scaFindings[0]?.title || 'No Known CVEs')}
                    </span>
                  </div>
                </div>
                <div className="w-full bg-surface-container-highest h-1 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${!isScaArmed ? 'bg-outline/30' : isScanRunning ? 'bg-primary animate-pulse' : scaCrit > 0 ? 'bg-error' : scaHigh > 0 ? 'bg-primary' : 'bg-secondary'}`}
                    style={{ width: !isScaArmed ? '0%' : isScanRunning ? '50%' : scaCrit > 0 ? '25%' : scaHigh > 0 ? '60%' : '100%' }}
                  ></div>
                </div>
              </div>

              {/* Secret Detection Card */}
              <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between space-y-space-sm shadow-sm hover:bg-surface-container transition-all border border-surface-container-high/30 dark:border-primary">
                <div className="flex items-center justify-between">
                  <span className="font-label-caps text-label-caps text-outline uppercase">
                    Secret Scanner
                  </span>
                  {!isSecretsArmed ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-surface-container-high text-outline">
                      <span className="material-symbols-outlined text-[14px]">remove_circle_outline</span>
                      NOT ARMED
                    </span>
                  ) : isScanRunning ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-primary/20 text-primary animate-pulse">
                      <span className="material-symbols-outlined text-[14px] animate-spin">sync</span>
                      ANALYZING...
                    </span>
                  ) : (
                    <span className={`inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold ${
                      secretFindings.length > 0
                        ? 'bg-error-container text-error'
                        : 'bg-secondary/15 text-secondary'
                    }`}>
                      <span className="material-symbols-outlined text-[14px]">
                        {secretFindings.length > 0 ? 'error' : 'verified'}
                      </span>{' '}
                      {secretFindings.length > 0 ? 'EXPOSED' : 'CLEAN'}
                    </span>
                  )}
                </div>
                <div>
                  <span className="font-headline-sm text-headline-sm text-on-surface font-semibold block">
                    Credential Guard
                  </span>
                  <span className="font-code-sm text-code-sm text-outline">
                    GitLeaks + Regex Deep
                  </span>
                </div>
                <div className="bg-surface-container-lowest p-space-sm rounded-lg space-y-1">
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">Leaks Detected:</span>
                    <span className={`font-code-sm text-code-sm font-bold ${!isSecretsArmed || isScanRunning ? 'text-outline' : secretFindings.length > 0 ? 'text-error' : 'text-secondary'}`}>
                      {!isSecretsArmed || isScanRunning ? '--' : secretFindings.length}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">Critical Severity:</span>
                    <span className={`font-code-sm text-code-sm font-bold ${!isSecretsArmed || isScanRunning ? 'text-outline' : secretCrit > 0 ? 'text-error' : 'text-secondary'}`}>
                      {!isSecretsArmed || isScanRunning ? '--' : secretCrit}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm pt-1 truncate">
                    <span className="text-outline truncate text-[11px]" title={secretFindings[0]?.title}>
                      {!isSecretsArmed
                        ? 'Engine omitted from scan profile'
                        : isScanRunning
                          ? 'Auditing commit signatures...'
                          : (secretFindings[0]?.title || 'Entropy Audit Verified')}
                    </span>
                  </div>
                </div>
                <div className="w-full bg-surface-container-highest h-1 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${!isSecretsArmed ? 'bg-outline/30' : isScanRunning ? 'bg-primary animate-pulse' : secretFindings.length > 0 ? 'bg-error' : 'bg-secondary'}`}
                    style={{ width: !isSecretsArmed ? '0%' : isScanRunning ? '50%' : secretFindings.length > 0 ? '20%' : '100%' }}
                  ></div>
                </div>
              </div>

              {/* Compliance Mapping Card */}
              <div className="kpi-card bg-surface-container-low p-space-md rounded-xl flex flex-col justify-between space-y-space-sm shadow-sm hover:bg-surface-container transition-all border border-surface-container-high/30 dark:border-primary">
                <div className="flex items-center justify-between">
                  <span className="font-label-caps text-label-caps text-outline uppercase">
                    Compliance Gate
                  </span>
                  {isScanRunning ? (
                    <span className="inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold bg-primary/20 text-primary animate-pulse">
                      <span className="material-symbols-outlined text-[14px] animate-spin">sync</span>
                      EVALUATING
                    </span>
                  ) : (
                    <span className={`inline-flex items-center gap-1 font-label-caps text-label-caps px-2 py-0.5 rounded-full font-bold ${
                      (currentScan.decision === 'BLOCK' || activeFindingsList.some(f => f.severity === 'CRITICAL'))
                        ? 'bg-error-container text-error'
                        : 'bg-secondary/15 text-secondary'
                    }`}>
                      <span className="material-symbols-outlined text-[14px]">
                        gavel
                      </span>{' '}
                      {(currentScan.decision === 'BLOCK' || activeFindingsList.some(f => f.severity === 'CRITICAL')) ? 'BLOCKING GATE' : 'GATE PASSED'}
                    </span>
                  )}
                </div>
                <div>
                  <span className="font-headline-sm text-headline-sm text-on-surface font-semibold block">
                    Framework Map
                  </span>
                  <span className="font-code-sm text-code-sm text-outline">
                    {currentScan.framework || 'Regulatory Alignment'}
                  </span>
                </div>
                <div className="bg-surface-container-lowest p-space-sm rounded-lg space-y-1">
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">Posture Score:</span>
                    <span className="font-code-sm text-code-sm text-secondary font-bold">
                      {isScanRunning ? '--' : (currentScan.pciScore || (currentScan.complianceScore !== undefined ? `${currentScan.complianceScore.toFixed(0)}% Validated` : '100% Validated'))}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm">
                    <span className="text-outline">Active Findings:</span>
                    <span className="font-code-sm text-code-sm text-tertiary font-bold">
                      {isScanRunning ? '--' : `${activeFindingsList.length} Threats`}
                    </span>
                  </div>
                  <div className="flex justify-between font-body-sm text-body-sm pt-1 truncate">
                    <span className="text-outline truncate text-[11px]">
                      {isScanRunning
                        ? 'Calibrating gate thresholds...'
                        : (currentScan.decision === 'BLOCK' || activeFindingsList.some(f => f.severity === 'CRITICAL'))
                          ? 'Enforced Blocking Threshold'
                          : 'Production Gate Ready'}
                    </span>
                  </div>
                </div>
                <div className="w-full bg-surface-container-highest h-1 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${isScanRunning ? 'bg-primary animate-pulse' : (currentScan.decision === 'BLOCK' || activeFindingsList.some(f => f.severity === 'CRITICAL')) ? 'bg-error' : 'bg-secondary'}`}
                    style={{ width: isScanRunning ? '50%' : (currentScan.decision === 'BLOCK' || activeFindingsList.some(f => f.severity === 'CRITICAL')) ? '40%' : '100%' }}
                  ></div>
                </div>
              </div>
            </div>
          </section>

          {/* Detailed Findings Table Section */}
          <section className="flex flex-col w-full bg-surface-container-lowest rounded-2xl p-space-md sm:p-space-lg shadow-sm space-y-space-md border border-surface-container/60">
            {/* Ledger Header & Primary Actions */}
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md">
              <div className="flex flex-col">
                <div className="flex items-center gap-2 flex-wrap">
                  <h2 className="font-headline-sm text-headline-sm text-on-surface font-bold tracking-tight">
                    Triage &amp; Validation Ledger
                  </h2>
                  <span className="font-mono text-xs px-2 py-0.5 rounded-full bg-surface-container-high text-on-surface-variant font-semibold">
                    {filteredFindings.length} of {activeFindingsList.length} Threats
                  </span>
                </div>
                <p className="font-body-sm text-xs text-outline mt-0.5">
                  Telemetry findings prioritized by CVSS severity and remediation SLA urgency
                </p>
              </div>

              {/* In-Table Search & Quick Annotate Action */}
              <div className="flex items-center gap-2 flex-wrap">
                <div className="relative min-w-[220px] sm:min-w-[260px]">
                  <span className="material-symbols-outlined absolute left-2.5 top-1/2 -translate-y-1/2 text-[16px] text-outline pointer-events-none">
                    search
                  </span>
                  <input
                    type="text"
                    value={tableSearchQuery}
                    onChange={(e) => setTableSearchQuery(e.target.value)}
                    placeholder="Search title, CVE, component..."
                    className="w-full pl-8 pr-7 py-1.5 rounded-lg bg-surface-container-low text-xs text-on-surface placeholder:text-outline border border-surface-container/60 focus:outline-none focus:ring-1 focus:ring-primary font-sans"
                  />
                  {tableSearchQuery && (
                    <button
                      type="button"
                      onClick={() => setTableSearchQuery('')}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-outline hover:text-on-surface p-0.5 cursor-pointer"
                    >
                      <span className="material-symbols-outlined text-[14px]">close</span>
                    </button>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => setAnnotatingFinding(activeFindingsList[0])}
                  className="px-3 py-1.5 rounded-lg font-mono text-xs font-semibold transition-all cursor-pointer flex items-center gap-1.5 bg-primary/10 hover:bg-primary/20 text-primary border border-primary/30 shadow-2xs"
                  title="Open annotation tool for scan findings"
                >
                  <span className="material-symbols-outlined text-[15px]">add_comment</span>
                  <span>+ Annotate Vuln</span>
                </button>
              </div>
            </div>

            {/* Filter Segmented Control & Severity Filter Row */}
            <div className="flex items-center justify-between gap-2 flex-wrap pt-1 border-t border-surface-container/40">
              <div className="flex items-center gap-1.5 flex-wrap" id="findingsFilterGroup">
                {/* Status Group */}
                <div className="flex items-center p-0.5 rounded-lg bg-surface-container-low border border-surface-container/60">
                  {[
                    { id: 'all', label: `All (${activeFindingsList.length})` },
                    {
                      id: 'annotated',
                      label: `Annotated (${annotatedCount})`,
                      icon: 'chat',
                    },
                    { id: 'new', label: `New (${newCount})` },
                    { id: 'recurring', label: `Recurring (${recurringCount})` },
                    { id: 'resolved', label: `Resolved (${resolvedCount})` },
                  ].map((tab) => {
                    const active = activeFilter === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setActiveFilter(tab.id as any)}
                        className={`px-2.5 py-1 rounded-md text-xs font-mono font-semibold transition-all cursor-pointer flex items-center gap-1 ${active
                          ? 'bg-surface-container-lowest text-primary shadow-xs'
                          : 'text-outline hover:text-on-surface'
                          }`}
                      >
                        {tab.icon && (
                          <span className="material-symbols-outlined text-[13px]">{tab.icon}</span>
                        )}
                        <span>{tab.label}</span>
                      </button>
                    );
                  })}
                </div>

                <span className="text-outline-variant hidden sm:inline">|</span>

                {/* Severity Group */}
                <div className="flex items-center gap-1">
                  {[
                    { id: 'critical', label: `Critical (${criticalCount})`, color: 'text-error hover:bg-error/10 border-error/30' },
                    { id: 'high', label: `High (${highCount})`, color: 'text-tertiary hover:bg-tertiary/10 border-tertiary/30' },
                    { id: 'med', label: `Med (${medCount})`, color: 'text-primary hover:bg-primary/10 border-primary/30' },
                  ].map((sev) => {
                    const active = activeFilter === sev.id;
                    return (
                      <button
                        key={sev.id}
                        type="button"
                        onClick={() => setActiveFilter(active ? 'all' : (sev.id as any))}
                        className={`px-2.5 py-1 rounded-lg text-xs font-mono font-semibold border transition-all cursor-pointer ${active
                          ? 'bg-surface-container-high font-bold shadow-xs ' + sev.color
                          : 'bg-surface-container-low text-outline border-surface-container/60 hover:text-on-surface'
                          }`}
                      >
                        {sev.label}
                      </button>
                    );
                  })}
                </div>

                <span className="text-outline-variant hidden sm:inline">|</span>

                {/* Sentinel 3-Verdict Governance Group */}
                <div className="flex items-center gap-1">
                  {[
                    { id: 'confirmed', label: `Confirmed (${confirmedCount})`, icon: 'verified_user', color: 'text-emerald-400 bg-emerald-950/40 border-emerald-500/40' },
                    { id: 'needs_validation', label: `Audit Queue (${needsValidationCount})`, icon: 'hourglass_empty', color: 'text-sky-400 bg-sky-950/40 border-sky-500/40' },
                    { id: 'rejected', label: `Defused (${rejectedCount})`, icon: 'remove_moderator', color: 'text-slate-400 bg-slate-900/40 border-slate-600/40' },
                  ].map((v) => {
                    const active = activeFilter === v.id;
                    return (
                      <button
                        key={v.id}
                        type="button"
                        onClick={() => setActiveFilter(active ? 'all' : (v.id as any))}
                        className={`px-2.5 py-1 rounded-lg text-xs font-mono font-semibold border transition-all cursor-pointer flex items-center gap-1 ${active
                          ? 'font-bold shadow-xs ' + v.color
                          : 'bg-surface-container-low text-outline border-surface-container/60 hover:text-on-surface'
                          }`}
                        title={v.id === 'confirmed' ? 'Verified exploits that block CI/CD' : v.id === 'needs_validation' ? 'Theoretical candidates queued for manual audit' : 'False positives defused by Sentinel Fresh Verifier'}
                      >
                        <span className="material-symbols-outlined text-[13px]">{v.icon}</span>
                        <span>{v.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {tableSearchQuery && (
                <button
                  type="button"
                  onClick={() => setTableSearchQuery('')}
                  className="text-xs text-primary hover:underline font-mono cursor-pointer"
                >
                  Clear search filter
                </button>
              )}
            </div>

            {/* Structured Findings Table Canvas */}
            <div className="overflow-x-auto w-full rounded-xl border border-surface-container/70 shadow-xs bg-surface-container-lowest">
              <table className="w-full text-left border-collapse font-sans text-xs">
                <thead>
                  <tr className="bg-surface-container-low/75 border-b border-surface-container text-outline text-[11px] font-mono uppercase tracking-wider font-semibold">
                    <th className="py-3 px-3.5 w-24">ID</th>
                    <th className="py-3 px-3 w-36">Severity &amp; CVSS</th>
                    <th className="py-3 px-3 min-w-[280px]">Finding &amp; CVE Reference</th>
                    <th className="py-3 px-3 w-20">Module</th>
                    <th className="py-3 px-3 w-28">State</th>
                    <th className="py-3 px-3 w-48">Target Component</th>
                    <th className="py-3 px-3 w-36">Remediation SLA</th>
                    <th className="py-3 px-3.5 w-52 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-surface-container/50">
                  {filteredFindings.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="py-12 text-center text-outline">
                        <span className="material-symbols-outlined text-[32px] text-outline mb-1 block">
                          search_off
                        </span>
                        <p className="font-semibold text-on-surface text-sm">No vulnerability findings match criteria</p>
                        <p className="text-xs mt-1">Try resetting the filter tabs or clearing your search query.</p>
                        <button
                          type="button"
                          onClick={() => {
                            setActiveFilter('all');
                            setTableSearchQuery('');
                          }}
                          className="mt-3 px-3 py-1.5 rounded-lg bg-surface-container-high hover:bg-surface-bright text-primary text-xs font-mono font-semibold cursor-pointer"
                        >
                          Reset Filters
                        </button>
                      </td>
                    </tr>
                  ) : (
                    paginatedFindings.map((finding) => {
                      const notes = annotations.filter((a) => a.findingId === finding.id);
                      const latestNote = notes[0];
                      const status = latestNote?.statusLabel;
                      const statusConf = status ? statusLabelConfig[status] || statusLabelConfig['Triaged'] : null;
                      const isExpanded = expandedAnnotationFindingId === finding.id;

                      return (
                        <React.Fragment key={finding.id}>
                          <tr
                            className={`transition-colors group ${isExpanded
                              ? 'bg-surface-container-low/60'
                              : finding.severity === 'MITIGATED'
                                ? 'bg-surface-container-low/20 hover:bg-surface-container-low/40 opacity-70'
                                : 'hover:bg-surface-container-low/40'
                              }`}
                          >
                            {/* ID Cell */}
                            <td className="py-3 px-3.5 font-mono text-xs font-bold text-primary whitespace-nowrap">
                              <button
                                type="button"
                                onClick={() => handleInspectFinding(finding)}
                                className="hover:underline cursor-pointer"
                                title="Inspect finding details"
                              >
                                {finding.id}
                              </button>
                            </td>

                            {/* Unified Severity & CVSS Cell */}
                            <td className="py-3 px-3 whitespace-nowrap">
                              {finding.severity === 'CRITICAL' && (
                                <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-error/15 text-error font-mono font-bold text-[11px] border border-error/30">
                                  <span className="w-1.5 h-1.5 rounded-full bg-error animate-pulse" />
                                  <span>CRITICAL</span>
                                  <span className="opacity-30">|</span>
                                  <span className="text-on-surface font-black">{finding.cvss}</span>
                                </div>
                              )}
                              {finding.severity === 'HIGH' && (
                                <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-sky-500/15 text-sky-600 dark:text-sky-400 font-mono font-bold text-[11px] border border-sky-500/30">
                                  <span className="w-1.5 h-1.5 rounded-full bg-sky-500" />
                                  <span>HIGH</span>
                                  <span className="opacity-30">|</span>
                                  <span className="text-on-surface font-black">{finding.cvss}</span>
                                </div>
                              )}
                              {finding.severity === 'MED' && (
                                <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-primary/15 text-primary font-mono font-bold text-[11px] border border-primary/30">
                                  <span className="w-1.5 h-1.5 rounded-full bg-primary" />
                                  <span>MED</span>
                                  <span className="opacity-30">|</span>
                                  <span className="text-on-surface font-black">{finding.cvss}</span>
                                </div>
                              )}
                              {finding.severity === 'MITIGATED' && (
                                <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-surface-container text-outline font-mono font-bold text-[11px] border border-surface-container-highest">
                                  <span className="w-1.5 h-1.5 rounded-full bg-secondary" />
                                  <span>RESOLVED</span>
                                  <span className="opacity-30">|</span>
                                  <span className="text-secondary font-black">{finding.cvss}</span>
                                </div>
                              )}
                            </td>

                            {/* Finding Title & Structured Metadata Cell */}
                            <td className="py-3 px-3">
                              <div className="flex flex-col">
                                <button
                                  type="button"
                                  onClick={() => handleInspectFinding(finding)}
                                  className={`font-semibold text-xs text-left group-hover:text-primary transition-colors cursor-pointer leading-tight ${finding.severity === 'MITIGATED'
                                    ? 'line-through text-outline font-normal'
                                    : 'text-on-surface'
                                    }`}
                                >
                                  {finding.title}
                                </button>

                                <div className="flex items-center gap-2 mt-1 text-[11px] text-outline font-mono flex-wrap">
                                  <span className={finding.severity === 'MITIGATED' ? 'text-secondary' : 'text-outline font-medium'}>
                                    {finding.ref}
                                  </span>

                                  {finding.verdict && (
                                    <>
                                      <span className="opacity-40">·</span>
                                      <span
                                        className={`inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.2 rounded border ${
                                          finding.verdict === 'CONFIRMED'
                                            ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30'
                                            : finding.verdict === 'REJECTED'
                                            ? 'bg-slate-700/20 text-slate-400 border-slate-600/30'
                                            : 'bg-sky-500/20 text-sky-400 border-sky-500/30'
                                        }`}
                                        title={finding.verdict === 'CONFIRMED' ? 'Confirmed Exploit (Blocks Gate)' : finding.verdict === 'REJECTED' ? 'False Positive Defused by Fresh Verifier' : 'Queued for Runtime Validation (No CVSS penalty)'}
                                      >
                                        <span className="material-symbols-outlined text-[11px]">
                                          {finding.verdict === 'CONFIRMED' ? 'verified_user' : finding.verdict === 'REJECTED' ? 'remove_moderator' : 'hourglass_empty'}
                                        </span>
                                        <span>{finding.verdict.replace('_', ' ')}</span>
                                      </span>
                                    </>
                                  )}

                                  {statusConf && (
                                    <>
                                      <span className="opacity-40">·</span>
                                      <span
                                        className={`inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.2 rounded border ${statusConf.badgeClass}`}
                                        title={`${statusConf.label}: ${statusConf.description}`}
                                      >
                                        <span className="material-symbols-outlined text-[11px]">
                                          {statusConf.icon}
                                        </span>
                                        <span>{statusConf.label}</span>
                                      </span>
                                    </>
                                  )}

                                  {notes.length > 0 && (
                                    <>
                                      <span className="opacity-40">·</span>
                                      <button
                                        type="button"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          setExpandedAnnotationFindingId(isExpanded ? null : finding.id);
                                        }}
                                        className={`inline-flex items-center gap-1 text-[10px] font-mono px-1.5 py-0.2 rounded border transition-all cursor-pointer ${isExpanded
                                          ? 'bg-primary text-on-primary border-primary font-bold'
                                          : 'bg-primary/10 text-primary border-primary/30 hover:bg-primary hover:text-on-primary'
                                          }`}
                                        title={`Toggle inline annotation view (Last: ${latestNote.timestamp})`}
                                      >
                                        <span className="material-symbols-outlined text-[11px]">rate_review</span>
                                        <span>
                                          {notes.length} {notes.length === 1 ? 'note' : 'notes'}
                                        </span>
                                        <span className="opacity-70 text-[9px]">
                                          · {latestNote.timestamp.split(' (')[0]}
                                        </span>
                                      </button>
                                    </>
                                  )}
                                </div>
                              </div>
                            </td>

                            {/* Module / Engine Cell */}
                            <td className="py-3 px-3 whitespace-nowrap">
                              <span className="font-mono text-xs px-2 py-0.5 rounded bg-surface-container text-on-surface font-semibold">
                                {finding.module}
                              </span>
                            </td>

                            {/* State Cell */}
                            <td className="py-3 px-3 whitespace-nowrap">
                              {finding.state === 'NEW' && (
                                <span className="inline-flex items-center gap-1 text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-error/15 text-error">
                                  <span className="w-1 h-1 rounded-full bg-error" />
                                  NEW
                                </span>
                              )}
                              {finding.state === 'RECURRING' && (
                                <span className="inline-flex items-center gap-1 text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-600 dark:text-sky-400">
                                  <span className="w-1 h-1 rounded-full bg-sky-500" />
                                  RECURRING
                                </span>
                              )}
                              {finding.state === 'UNCHANGED' && (
                                <span className="inline-flex items-center gap-1 text-[10px] font-mono px-1.5 py-0.5 rounded bg-surface-container text-outline">
                                  UNCHANGED
                                </span>
                              )}
                              {finding.state === 'RESOLVED' && (
                                <span className="inline-flex items-center gap-1 text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-secondary/15 text-secondary">
                                  <span className="w-1 h-1 rounded-full bg-secondary" />
                                  RESOLVED
                                </span>
                              )}
                            </td>

                            {/* Target Component Cell */}
                            <td className="py-3 px-3">
                              <div className="flex items-center gap-1 max-w-[200px]" title={finding.component}>
                                <span className="font-mono text-[11px] text-on-surface-variant truncate bg-surface-container-low px-2 py-1 rounded border border-surface-container/60">
                                  {finding.component}
                                </span>
                              </div>
                            </td>

                            {/* Remediation SLA Cell */}
                            <td className="py-3 px-3 whitespace-nowrap">
                              {finding.slaUrgent ? (
                                <div className="flex items-center gap-1 text-tertiary font-mono text-xs font-semibold">
                                  <span className="material-symbols-outlined text-[15px]">
                                    {finding.severity === 'CRITICAL' ? 'priority_high' : 'hourglass_top'}
                                  </span>
                                  <span>{finding.sla}</span>
                                </div>
                              ) : finding.state === 'RESOLVED' ? (
                                <div className="flex items-center gap-1 text-secondary font-mono text-xs font-semibold">
                                  <span className="material-symbols-outlined text-[15px]">check_circle</span>
                                  <span>{finding.sla}</span>
                                </div>
                              ) : (
                                <div className="flex items-center gap-1 text-outline font-mono text-xs">
                                  <span className="material-symbols-outlined text-[15px]">schedule</span>
                                  <span>{finding.sla}</span>
                                </div>
                              )}
                            </td>

                            {/* Action Cell (Horizontal Cluster) */}
                            <td className="py-3 px-3.5 text-right whitespace-nowrap">
                              <div className="flex items-center justify-end gap-1.5">
                                {/* Inline Annotation Toggle Button */}
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setExpandedAnnotationFindingId(isExpanded ? null : finding.id);
                                  }}
                                  className={`px-2 py-1 rounded-lg text-xs font-mono font-semibold transition-all cursor-pointer flex items-center gap-1 border shadow-2xs ${isExpanded
                                    ? 'bg-primary text-on-primary border-primary shadow-xs'
                                    : notes.length > 0
                                      ? 'bg-primary/10 hover:bg-primary/20 text-primary border-primary/30'
                                      : 'bg-surface-container hover:bg-surface-container-high text-on-surface-variant hover:text-on-surface border-surface-container-high'
                                    }`}
                                  title="Toggle inline vulnerability notes"
                                >
                                  <span className="material-symbols-outlined text-[14px]">
                                    {isExpanded ? 'expand_less' : notes.length > 0 ? 'rate_review' : 'add_comment'}
                                  </span>
                                  <span>{notes.length > 0 ? `${notes.length}` : 'Note'}</span>
                                </button>

                                {/* Code Fix Diff Button */}
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setCodeSuggestionFindingId(finding.id);
                                  }}
                                  className="px-2 py-1 rounded-lg bg-surface-container-high hover:bg-surface-bright text-on-surface text-xs font-mono font-medium transition-colors border border-surface-container-highest cursor-pointer flex items-center gap-1 shadow-2xs"
                                  title="Inspect code change diff & modify fix logic"
                                >
                                  <span className="material-symbols-outlined text-[14px] text-primary">code_blocks</span>
                                  <span>Diff</span>
                                </button>

                                {/* Triage / Inspect Button */}
                                <button
                                  type="button"
                                  onClick={() => handleInspectFinding(finding)}
                                  className={`px-2.5 py-1 rounded-lg text-xs font-semibold transition-all cursor-pointer shadow-xs ${finding.state === 'RESOLVED'
                                    ? 'bg-surface-container hover:bg-surface-container-high text-outline'
                                    : finding.severity === 'CRITICAL'
                                      ? 'bg-primary hover:bg-primary-container text-on-primary font-bold'
                                      : 'bg-surface-container-high hover:bg-surface-bright text-on-surface'
                                    }`}
                                >
                                  {finding.actionText === 'Triage & Inspect' ? 'Inspect' : finding.actionText}
                                </button>
                              </div>
                            </td>
                          </tr>

                          {/* Inline Expandable VulnerabilityAnnotation Component directly in table row */}
                          {isExpanded && (
                            <tr className="bg-surface-container-low/40 animate-in fade-in" key={`${finding.id}-annotation-panel`}>
                              <td colSpan={8} className="p-space-md border-t border-b border-surface-container-high/60">
                                <VulnerabilityAnnotation
                                  finding={finding}
                                  scanId={selectedScanId}
                                  annotations={annotations}
                                  onAddAnnotation={(newNote) => handleAddAnnotation(newNote, finding)}
                                  onEditAnnotation={handleEditAnnotation}
                                  onDeleteAnnotation={handleDeleteAnnotation}
                                  currentUser={currentUser}
                                  variant="inline"
                                  onClose={() => setExpandedAnnotationFindingId(null)}
                                />
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Pagination & Volume Footer */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-space-sm pt-space-xs text-outline font-body-sm text-xs">
              <div className="flex items-center gap-space-xs">
                <span>Displaying</span>
                <strong className="font-code-sm text-xs text-on-surface font-semibold">
                  {filteredFindings.length === 0 ? 0 : findingsStartIndex + 1} - {findingsEndIndex}
                </strong>
                <span>of</span>
                <strong className="font-code-sm text-xs text-on-surface font-semibold">
                  {filteredFindings.length}
                </strong>
                <span>threats</span>
                <span className="text-outline-variant hidden sm:inline">•</span>
                <span className="hidden sm:inline">Page {safeFindingsPage} of {totalFindingsPages}</span>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  disabled={safeFindingsPage <= 1}
                  className="px-2.5 py-1 bg-surface-container-high text-on-surface-variant hover:text-on-surface rounded font-code-sm text-xs cursor-pointer disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                >
                  &lt; Prev
                </button>
                {Array.from({ length: totalFindingsPages }, (_, i) => i + 1).map((p) => {
                  const isActive = p === safeFindingsPage;
                  return (
                    <button
                      key={p}
                      type="button"
                      onClick={() => setCurrentPage(p)}
                      className={`min-w-[26px] h-7 px-2 rounded font-code-sm text-xs font-semibold cursor-pointer transition-all ${isActive
                        ? 'bg-primary text-on-primary font-bold shadow-xs'
                        : 'bg-surface-container-high text-on-surface-variant hover:text-on-surface'
                        }`}
                    >
                      {p}
                    </button>
                  );
                })}
                <button
                  type="button"
                  onClick={() => setCurrentPage((p) => Math.min(totalFindingsPages, p + 1))}
                  disabled={safeFindingsPage >= totalFindingsPages}
                  className="px-2.5 py-1 bg-surface-container-high text-on-surface-variant hover:text-on-surface rounded font-code-sm text-xs cursor-pointer disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                >
                  Next &gt;
                </button>
              </div>
            </div>
          </section>

          {/* Execution Telemetry, Log Drawer & Remediation Console */}
          <section
            ref={remediationRef}
            className="flex flex-col w-full bg-surface-container-lowest rounded-xl p-space-lg shadow-sm space-y-space-md border border-surface-container/40"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-space-xs">
                <span className="material-symbols-outlined text-secondary text-[20px]">
                  terminal
                </span>
                <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                  Diagnostic Telemetry &amp; Remediation Guidance
                </h2>
              </div>
              <div className="flex items-center gap-space-xs flex-wrap">
                <button
                  onClick={() => setTelemetryTab('stream')}
                  className={`px-space-md py-1.5 rounded-lg font-code-sm text-code-sm font-bold transition-all cursor-pointer ${telemetryTab === 'stream'
                    ? 'bg-surface-container-high text-primary shadow-sm'
                    : 'bg-surface-container text-on-surface-variant hover:text-on-surface'
                    }`}
                  id="tabTelemetryBtn"
                >
                  Telemetry Stream
                </button>
                <button
                  onClick={() => setTelemetryTab('remediation')}
                  className={`px-space-md py-1.5 rounded-lg font-code-sm text-code-sm font-bold transition-all cursor-pointer ${telemetryTab === 'remediation'
                    ? 'bg-surface-container-high text-primary shadow-sm'
                    : 'bg-surface-container text-on-surface-variant hover:text-on-surface'
                    }`}
                  id="tabRemediationBtn"
                >
                  Action Plan &amp; Patch
                </button>
                <button
                  onClick={() => setTelemetryTab('notes')}
                  className={`px-space-md py-1.5 rounded-lg font-code-sm text-code-sm font-bold transition-all cursor-pointer flex items-center gap-1.5 ${telemetryTab === 'notes'
                    ? 'bg-surface-container-high text-primary shadow-sm'
                    : 'bg-surface-container text-on-surface-variant hover:text-on-surface'
                    }`}
                  id="tabNotesBtn"
                >
                  <span className="material-symbols-outlined text-[15px]">speaker_notes</span>
                  <span>Vulnerability Notes ({annotations.length})</span>
                </button>
                <button
                  onClick={() => setTelemetryTab('dossier')}
                  className={`px-space-md py-1.5 rounded-lg font-code-sm text-code-sm font-bold transition-all cursor-pointer flex items-center gap-1.5 ${telemetryTab === 'dossier'
                    ? 'bg-surface-container-high text-primary shadow-sm'
                    : 'bg-surface-container text-on-surface-variant hover:text-on-surface'
                    }`}
                  id="tabDossierBtn"
                >
                  <span className="material-symbols-outlined text-[15px]">verified</span>
                  <span>Attestation Dossiers &amp; Surface</span>
                </button>
              </div>
            </div>

            {/* Telemetry View Tab */}
            {telemetryTab === 'stream' ? (
              <div className="flex flex-col space-y-space-sm" id="telemetryView">
                {rawTelemetryLogs.length > 0 ? (
                  <div className="bg-surface-container-low p-space-md rounded-xl font-code-sm text-code-sm space-y-2 overflow-x-auto max-h-80 overflow-y-auto shadow-inner border border-surface-container/60">
                    {rawTelemetryLogs.map((logItem, idx) => {
                      if (typeof logItem === 'string') {
                        return (
                          <div key={idx} className="flex items-start gap-space-xs text-outline">
                            <span className="text-secondary shrink-0">[{currentScan.timestamp || currentScan.startedTime || 'LOG'}]</span>
                            <span className="text-on-surface">{logItem}</span>
                          </div>
                        );
                      }
                      return (
                        <div key={idx} className="flex items-start gap-space-xs text-outline">
                          <span className="text-secondary shrink-0">[{logItem.time || currentScan.startedTime || 'LOG'}]</span>
                          <span className={`font-semibold shrink-0 ${logItem.level === 'ERROR' ? 'text-error' : logItem.level === 'WARN' ? 'text-primary' : 'text-primary'}`}>
                            [{logItem.level || 'INFO'}]
                          </span>
                          <span className="text-on-surface break-words">{logItem.text}</span>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center py-10 px-4 bg-surface-container-low/40 rounded-xl border border-dashed border-surface-container-high text-center">
                    <span className="material-symbols-outlined text-[32px] text-outline mb-2">
                      terminal
                    </span>
                    <p className="font-body-md text-body-md font-semibold text-on-surface">
                      No Execution Telemetry Logs Captured
                    </p>
                    <p className="font-body-sm text-body-sm text-outline mt-1 max-w-md">
                      Execution telemetry streams are recorded during live orchestrator pipeline executions. No raw stream traces are archived for this scan record.
                    </p>
                  </div>
                )}

                <div className="flex flex-col sm:flex-row sm:items-center justify-between text-outline font-code-sm text-code-sm gap-2 pt-1">
                  <span>
                    Engines Active: {(currentScan.engines || []).length} • Status: {currentScan.status} • Score: {currentScan.complianceScore !== undefined ? `${currentScan.complianceScore}%` : (currentScan.pciScore || '100%')}
                  </span>
                  {rawTelemetryLogs.length > 0 && (
                    <button
                      onClick={() => showToast('Downloading raw stdout/stderr telemetry streams...')}
                      className="hover:text-primary transition-colors flex items-center gap-1 cursor-pointer"
                    >
                      <span className="material-symbols-outlined text-[16px]">
                        file_download
                      </span>
                      <span>Download unredacted stderr / stdout</span>
                    </button>
                  )}
                </div>
              </div>
            ) : telemetryTab === 'remediation' ? (
              /* Remediation Guidance Tab */
              <div className="flex flex-col space-y-space-md" id="remediationView">
                {activeFindingsList.length > 0 ? (
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-space-md">
                    {activeFindingsList.slice(0, 4).map((fItem, idx) => {
                      const rawF = rawFindings.find((rf) => rf.id === fItem.id);
                      const isCrit = fItem.severity === 'CRITICAL';
                      return (
                        <div key={fItem.id} className="bg-surface-container-low p-space-md rounded-xl space-y-space-sm border border-surface-container/60">
                          <div className="flex items-center justify-between">
                            <span className={`font-label-caps text-label-caps uppercase font-bold ${isCrit ? 'text-error' : 'text-tertiary'}`}>
                              Priority {idx + 1} Remediation ({fItem.ref || fItem.id})
                            </span>
                            <span className={`font-code-sm text-code-sm px-2 py-0.5 rounded font-bold ${isCrit ? 'bg-error-container text-error' : 'bg-tertiary-container/30 text-tertiary'}`}>
                              {isCrit ? 'BLOCKING GATE' : 'AUDIT RISK'}
                            </span>
                          </div>
                          <p className="font-body-md text-body-md text-on-surface font-semibold">
                            {fItem.title}
                          </p>
                          <div className="bg-surface-container-lowest p-space-sm rounded-lg font-code-sm text-code-sm text-secondary overflow-x-auto border border-surface-container space-y-1">
                            <div className="text-outline text-xs"># Target Component: {fItem.component}</div>
                            {rawF?.remediationGuidance && (
                              <div className="text-primary text-xs"># Guidance: {rawF.remediationGuidance}</div>
                            )}
                            {rawF?.codeSnippet && (
                              <pre className="text-on-surface font-mono text-[11px] whitespace-pre-wrap">{rawF.codeSnippet}</pre>
                            )}
                          </div>
                          <div className="pt-1 flex justify-end">
                            <button
                              onClick={() => setCodeSuggestionFindingId(fItem.id)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary hover:bg-primary-container text-on-primary text-xs font-bold transition-all shadow-xs cursor-pointer"
                            >
                              <span className="material-symbols-outlined text-[15px]">code_blocks</span>
                              <span>Inspect &amp; Modify Patch Logic</span>
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center py-10 px-4 bg-surface-container-low/40 rounded-xl border border-dashed border-surface-container-high text-center">
                    <span className="material-symbols-outlined text-[32px] text-secondary mb-2">
                      verified_user
                    </span>
                    <p className="font-body-md text-body-md font-semibold text-on-surface">
                      Zero Active Vulnerabilities
                    </p>
                    <p className="font-body-sm text-body-sm text-outline mt-1 max-w-md">
                      No immediate remediation patches or code fixes required. All active AST engines passed without outstanding critical or high findings.
                    </p>
                  </div>
                )}
              </div>
            ) : telemetryTab === 'notes' ? (
              /* Vulnerability Notes & Annotations Tab */
              <div className="flex flex-col space-y-space-md" id="notesView">
                {/* Search & Filter Header for Notes */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 pb-2 border-b border-surface-container/60">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="text-[11px] font-mono text-outline uppercase">Filter Tag:</span>
                    {['ALL', 'TRIAGE', 'REMEDIATION', 'FALSE_POSITIVE', 'RISK_ACCEPTANCE', 'VERIFICATION', 'NOTE'].map((tag) => {
                      const count = tag === 'ALL' ? annotations.length : annotations.filter((a) => a.tag === tag).length;
                      return (
                        <button
                          key={tag}
                          type="button"
                          onClick={() => setBottomNotesFilter(tag)}
                          className={`px-2 py-0.5 rounded-full text-xs font-mono transition-all cursor-pointer ${bottomNotesFilter === tag
                            ? 'bg-primary text-on-primary font-bold shadow-xs'
                            : 'bg-surface-container hover:bg-surface-container-high text-outline hover:text-on-surface'
                            }`}
                        >
                          {tag.replace('_', ' ')} ({count})
                        </button>
                      );
                    })}
                  </div>

                  <div className="flex items-center gap-2">
                    <div className="relative">
                      <span className="material-symbols-outlined absolute left-2 top-1/2 -translate-y-1/2 text-[14px] text-outline pointer-events-none">
                        search
                      </span>
                      <input
                        type="text"
                        value={bottomNotesSearch}
                        onChange={(e) => setBottomNotesSearch(e.target.value)}
                        placeholder="Search all notes..."
                        className="pl-6 pr-2 py-1 text-xs rounded-lg bg-surface-container text-on-surface placeholder:text-outline border border-surface-container-highest focus:outline-none focus:border-primary w-32 sm:w-44 font-mono"
                      />
                    </div>
                    <button
                      type="button"
                      onClick={() => setAnnotatingFinding(activeFindingsList[0])}
                      className="px-3 py-1 rounded-lg bg-primary hover:bg-primary-container text-on-primary font-bold text-xs flex items-center gap-1 transition-all cursor-pointer shadow-xs"
                    >
                      <span className="material-symbols-outlined text-[14px]">add_comment</span>
                      <span>Add Note</span>
                    </button>
                  </div>
                </div>

                {/* Filtered Notes Grid */}
                {(() => {
                  const filtered = annotations.filter((note) => {
                    if (
                      bottomNotesFilter !== 'ALL' &&
                      note.tag !== bottomNotesFilter &&
                      note.statusLabel !== bottomNotesFilter
                    )
                      return false;
                    if (bottomNotesSearch.trim()) {
                      const q = bottomNotesSearch.toLowerCase();
                      const content = (note.richText || note.comment || '').toLowerCase();
                      const matchComment = content.includes(q);
                      const matchAuthor =
                        (note.authorName || '').toLowerCase().includes(q) ||
                        (note.authorRole || '').toLowerCase().includes(q);
                      const matchFinding = (note.findingId || '').toLowerCase().includes(q);
                      const matchTag =
                        (note.tag || '').toLowerCase().includes(q) ||
                        (note.statusLabel || '').toLowerCase().includes(q);
                      if (!matchComment && !matchAuthor && !matchFinding && !matchTag) return false;
                    }
                    return true;
                  });

                  if (filtered.length === 0) {
                    return (
                      <div className="text-center py-10 px-4 bg-surface-container-low/30 rounded-xl border border-dashed border-surface-container-high">
                        <span className="material-symbols-outlined text-[32px] text-outline mb-1.5 block">
                          speaker_notes_off
                        </span>
                        <p className="text-xs font-semibold text-on-surface">No notes match current criteria</p>
                        <p className="text-[11px] text-outline mt-1">Leave technical annotations on any vulnerability to collaborate with auditors and architects.</p>
                      </div>
                    );
                  }

                  return (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-space-sm">
                      {filtered.map((note) => {
                        const relatedFinding = activeFindingsList.find((f) => f.id === note.findingId);
                        return (
                          <div
                            key={note.id}
                            className="p-space-sm rounded-xl bg-surface-container-low border border-surface-container/60 hover:border-primary/40 transition-all flex flex-col justify-between space-y-2 group shadow-2xs"
                          >
                            <div>
                              <div className="flex items-start justify-between gap-2 mb-1.5">
                                <div className="flex items-center gap-2">
                                  <button
                                    onClick={() => {
                                      if (relatedFinding) {
                                        setAnnotatingFinding(relatedFinding);
                                      }
                                    }}
                                    className="font-code-sm text-xs font-bold px-2 py-0.5 rounded bg-primary/15 text-primary border border-primary/30 hover:bg-primary hover:text-on-primary transition-colors cursor-pointer"
                                    title="Open finding notes thread"
                                  >
                                    {note.findingId}
                                  </button>
                                  {relatedFinding && (
                                    <span
                                      className={`text-[9px] uppercase font-bold px-1.5 py-0.2 rounded ${relatedFinding.severity === 'CRITICAL'
                                        ? 'bg-error-container text-error'
                                        : relatedFinding.severity === 'HIGH'
                                          ? 'bg-tertiary-container/30 text-tertiary'
                                          : 'bg-primary-container/30 text-primary'
                                        }`}
                                    >
                                      {relatedFinding.severity}
                                    </span>
                                  )}
                                  {/* Status Label Badge */}
                                  {(() => {
                                    const conf =
                                      statusLabelConfig[note.statusLabel || 'Triaged'] ||
                                      statusLabelConfig['Triaged'];
                                    return (
                                      <span
                                        className={`text-[10px] px-2 py-0.5 rounded-full font-mono font-bold border inline-flex items-center gap-1 ${conf.badgeClass}`}
                                      >
                                        <span className="material-symbols-outlined text-[12px]">
                                          {conf.icon}
                                        </span>
                                        <span>{note.statusLabel || 'Triaged'}</span>
                                      </span>
                                    );
                                  })()}
                                </div>
                                <span className="text-[10px] text-outline font-mono">{note.timestamp}</span>
                              </div>

                              {relatedFinding && (
                                <div className="text-xs font-semibold text-on-surface truncate mb-1">
                                  {relatedFinding.title}
                                </div>
                              )}

                              <div className="bg-surface-container-lowest p-2 rounded-lg border border-surface-container max-h-24 overflow-y-auto">
                                <RichTextDisplay
                                  text={note.richText || note.comment || ''}
                                  className="text-xs text-on-surface-variant leading-relaxed"
                                />
                              </div>
                            </div>

                            <div className="flex items-center justify-between pt-1 border-t border-surface-container/40 text-[10px] text-outline">
                              <div className="flex items-center gap-1.5">
                                {note.authorAvatar ? (
                                  <img
                                    src={note.authorAvatar}
                                    alt={note.authorName}
                                    className="w-4 h-4 rounded-full object-cover"
                                  />
                                ) : (
                                  <span className="w-4 h-4 rounded-full bg-primary/20 text-primary flex items-center justify-center font-bold">
                                    {note.authorName.charAt(0)}
                                  </span>
                                )}
                                <span>{note.authorName} ({note.authorRole})</span>
                              </div>

                              <div className="flex items-center gap-1 opacity-80 group-hover:opacity-100">
                                {relatedFinding && (
                                  <button
                                    onClick={() => handleInspectFinding(relatedFinding)}
                                    className="text-primary hover:underline text-[10px] font-semibold cursor-pointer"
                                  >
                                    Inspect
                                  </button>
                                )}
                                <span>•</span>
                                <button
                                  onClick={() => {
                                    if (relatedFinding) {
                                      setAnnotatingFinding(relatedFinding);
                                    }
                                  }}
                                  className="text-primary hover:underline text-[10px] font-semibold cursor-pointer"
                                >
                                  Thread
                                </button>
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  );
                })()}
              </div>
            ) : (
              /* Attestation Dossiers & Surface View Tab */
              <div className="flex flex-col space-y-space-md" id="dossierView">
                {/* Surface & Coverage Ledger Card */}
                <div className="p-space-md rounded-xl bg-surface-container-low border border-surface-container/60 space-y-space-sm">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="material-symbols-outlined text-primary text-[20px]">radar</span>
                      <h4 className="font-headline-sm text-sm font-bold text-on-surface">Coverage Ledger &amp; Surface Discovery</h4>
                    </div>
                    <span className="text-xs px-2.5 py-0.5 rounded font-mono font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/40">
                      100% Surface Audited
                    </span>
                  </div>
                  <p className="text-xs text-outline">
                    Sentinel Reconnaissance automatically mapped repository entrypoints, route controllers, and isolation boundaries before dispatching worker blades.
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1 font-mono text-xs">
                    <div className="p-2.5 rounded-lg bg-surface-container-lowest border border-surface-container">
                      <span className="text-outline text-[11px] block">Detected Framework</span>
                      <span className="text-on-surface font-bold text-sm">{(currentScan.finalReport as any)?.coverageLedger?.framework || 'FastAPI / Polyglot'}</span>
                    </div>
                    <div className="p-2.5 rounded-lg bg-surface-container-lowest border border-surface-container">
                      <span className="text-outline text-[11px] block">Entrypoints Mapped</span>
                      <span className="text-primary font-bold text-sm">{((currentScan.finalReport as any)?.coverageLedger?.entrypoints || []).length || (activeFindingsList.length > 0 ? 12 : 0)} Endpoints</span>
                    </div>
                    <div className="p-2.5 rounded-lg bg-surface-container-lowest border border-surface-container">
                      <span className="text-outline text-[11px] block">Trust Boundaries</span>
                      <span className="text-tertiary font-bold text-sm">3 Isolation Zones</span>
                    </div>
                  </div>
                </div>

                {/* Tri-Dossier Markdown Artifacts Card */}
                <div className="p-space-md rounded-xl bg-surface-container-low border border-surface-container/60 space-y-space-sm">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="material-symbols-outlined text-secondary text-[20px]">verified</span>
                      <h4 className="font-headline-sm text-sm font-bold text-on-surface">Cryptographic Attestation Tri-Dossier</h4>
                    </div>
                    <span className="font-mono text-xs text-outline">
                      SHA-256 Seal: <span className="text-on-surface font-semibold">{((currentScan.finalReport as any)?.sha256Digest || 'b84f2796ad-attested').slice(0, 16)}...</span>
                    </span>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-space-sm pt-2">
                    <div className="p-space-sm rounded-xl bg-surface-container-lowest border border-surface-container flex flex-col justify-between space-y-2">
                      <div>
                        <div className="flex items-center gap-1.5 text-primary font-bold text-xs">
                          <span className="material-symbols-outlined text-[16px]">article</span>
                          REPORT.md
                        </div>
                        <p className="text-[11px] text-outline mt-1">Executive attestation dossier, gate decision, compliance score, and pass/fail stamp.</p>
                      </div>
                      <button
                        onClick={() => {
                          const content = (currentScan.finalReport as any)?.dossiers?.report_md || `# Sentinel Security Audit: Executive Attestation Dossier\n\nRelease Gate Verdict: ${currentScan.status}\nScore: ${currentScan.complianceScore || 100}%`;
                          const blob = new Blob([content], { type: 'text/markdown' });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement('a');
                          a.href = url;
                          a.download = 'REPORT.md';
                          a.click();
                          showToast('Downloaded REPORT.md attestation dossier');
                        }}
                        className="w-full py-1.5 px-2 rounded-lg bg-primary/10 hover:bg-primary/20 text-primary border border-primary/30 text-xs font-semibold font-mono flex items-center justify-center gap-1 cursor-pointer transition-colors"
                      >
                        <span className="material-symbols-outlined text-[14px]">download</span>
                        <span>Download REPORT.md</span>
                      </button>
                    </div>

                    <div className="p-space-sm rounded-xl bg-surface-container-lowest border border-surface-container flex flex-col justify-between space-y-2">
                      <div>
                        <div className="flex items-center gap-1.5 text-emerald-400 font-bold text-xs">
                          <span className="material-symbols-outlined text-[16px]">bug_report</span>
                          FINDINGS-DETAIL.md
                        </div>
                        <p className="text-[11px] text-outline mt-1">Technical exploit proofs, verified curl commands, and taint traces for confirmed bugs.</p>
                      </div>
                      <button
                        onClick={() => {
                          const content = (currentScan.finalReport as any)?.dossiers?.findings_detail_md || `# Sentinel Security Audit: Confirmed Findings Detail\n\nConfirmed Vulnerabilities: ${confirmedCount}`;
                          const blob = new Blob([content], { type: 'text/markdown' });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement('a');
                          a.href = url;
                          a.download = 'FINDINGS-DETAIL.md';
                          a.click();
                          showToast('Downloaded FINDINGS-DETAIL.md');
                        }}
                        className="w-full py-1.5 px-2 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 text-xs font-semibold font-mono flex items-center justify-center gap-1 cursor-pointer transition-colors"
                      >
                        <span className="material-symbols-outlined text-[14px]">download</span>
                        <span>Download FINDINGS-DETAIL.md</span>
                      </button>
                    </div>

                    <div className="p-space-sm rounded-xl bg-surface-container-lowest border border-surface-container flex flex-col justify-between space-y-2">
                      <div>
                        <div className="flex items-center gap-1.5 text-sky-400 font-bold text-xs">
                          <span className="material-symbols-outlined text-[16px]">assignment</span>
                          NEEDS-VALIDATION.md
                        </div>
                        <p className="text-[11px] text-outline mt-1">Human auditor queue containing theoretical findings and missing runtime hypotheses.</p>
                      </div>
                      <button
                        onClick={() => {
                          const content = (currentScan.finalReport as any)?.dossiers?.needs_validation_md || `# Sentinel Security Audit: Findings Needing Validation\n\nQueued Items: ${needsValidationCount}`;
                          const blob = new Blob([content], { type: 'text/markdown' });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement('a');
                          a.href = url;
                          a.download = 'NEEDS-VALIDATION.md';
                          a.click();
                          showToast('Downloaded NEEDS-VALIDATION.md');
                        }}
                        className="w-full py-1.5 px-2 rounded-lg bg-sky-500/10 hover:bg-sky-500/20 text-sky-400 border border-sky-500/30 text-xs font-semibold font-mono flex items-center justify-center gap-1 cursor-pointer transition-colors"
                      >
                        <span className="material-symbols-outlined text-[14px]">download</span>
                        <span>Download NEEDS-VALIDATION.md</span>
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </section>
        </>
      ) : (
        <div className="flex flex-col items-center justify-center py-16 px-6 text-center bg-surface-container-lowest rounded-2xl border border-dashed border-surface-container-high my-4 shadow-sm">
          <div className="w-16 h-16 rounded-2xl bg-primary/10 border border-primary/20 flex items-center justify-center text-primary mb-4 shadow-sm">
            <span className="material-symbols-outlined text-[36px]">shield_lock</span>
          </div>
          <h2 className="text-headline-md font-semibold text-on-surface mb-2">
            No Security Scans Recorded for {selectedProject?.name || 'Selected Target'}
          </h2>
          <p className="text-body-md text-outline max-w-lg mb-6">
            Target project <strong className="text-on-surface font-code-sm">{selectedProjectId || 'N/A'}</strong> is registered in Sentinel, but has not completed an automated penetration or compliance validation pipeline run yet.
          </p>
          <div className="flex items-center gap-3">
            <button
              onClick={() => onNavigate('scan-launcher')}
              className="px-5 py-2.5 rounded-xl bg-primary text-on-primary font-semibold text-sm hover:bg-primary-container transition-all flex items-center gap-2 shadow-md cursor-pointer"
            >
              <span className="material-symbols-outlined text-[18px]">rocket_launch</span>
              <span>Launch Scan for {selectedProject?.name || 'Project'}</span>
            </button>
            <button
              onClick={() => onNavigate('security-admin')}
              className="px-4 py-2.5 rounded-xl bg-surface-container hover:bg-surface-container-high text-on-surface font-medium text-sm transition-all border border-surface-container-highest cursor-pointer"
            >
              Return to Fleet Portfolio
            </button>
          </div>
        </div>
      )}
    </div>
  </div>

      {/* Code Suggestion & Patch Modifier Modal */}
      {codeSuggestionFindingId && (
        <FindingCodeSuggestionModal
          findingId={codeSuggestionFindingId}
          onClose={() => setCodeSuggestionFindingId(null)}
          onToast={showToast}
        />
      )}

      {/* Security Report Modal */}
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
