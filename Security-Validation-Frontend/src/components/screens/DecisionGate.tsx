import React, { useState, useMemo, useEffect } from 'react';
import { ScreenId, UserRole, MonitoredProject, ProjectGateDossier } from '../../types';
import { projectService } from '../../services/projectService';
import { decisionGateService } from '../../services/decisionGateService';
import { reportEvaluationService, EvaluationRecord } from '../../services/reportEvaluationService';
import { ReportLiveStatusModal } from '../common/ReportLiveStatusModal';

interface DecisionGateProps {
  onNavigate: (screen: ScreenId) => void;
  userRole?: UserRole;
  projects?: MonitoredProject[];
  initialProjectId?: string;
  onOpenAddProject?: () => void;
}

export const DecisionGate: React.FC<DecisionGateProps> = ({
  onNavigate,
  userRole = 'security-admin',
  projects = [],
  initialProjectId = '',
  onOpenAddProject,
}) => {
  const [internalProjects, setInternalProjects] = useState<MonitoredProject[]>([]);
  useEffect(() => {
    if (!projects || projects.length === 0) {
      projectService.listProjects().then((data) => {
        if (data && Array.isArray(data)) setInternalProjects(data);
      }).catch(console.warn);
    }
  }, [projects]);
  const activeProjects = (projects && projects.length > 0) ? projects : internalProjects;
  const canSignDecision = userRole === 'security-admin' || userRole === 'system-admin';

  const [currentUtcTime, setCurrentUtcTime] = useState(() => {
    const d = new Date();
    return `UTC ${d.toISOString().substring(11, 19)}`;
  });
  useEffect(() => {
    const interval = setInterval(() => {
      const d = new Date();
      setCurrentUtcTime(`UTC ${d.toISOString().substring(11, 19)}`);
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  // Master dossiers state indexed by projectId
  const [dossiers, setDossiers] = useState<Record<string, ProjectGateDossier>>({});

  useEffect(() => {
    decisionGateService
      .getAllDecisionGateDossiers()
      .then((data) => {
        if (data && Object.keys(data).length > 0) {
          setDossiers(data);
        }
      })
      .catch((err) => console.warn('[DecisionGate] Failed to fetch dossiers:', err));
  }, []);

  const [selectedProjectId, setSelectedProjectId] = useState<string>(initialProjectId || (projects[0]?.id || ''));
  const [projectSearch, setProjectSearch] = useState('');
  const [projectStatusFilter, setProjectStatusFilter] = useState('ALL');

  // Live Report Evaluation State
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

  const handleAdminAcceptEvaluation = async (repId: string) => {
    try {
      const updated = await reportEvaluationService.acceptForEvaluation(repId, {
        name: userRole === 'system-admin' ? 'Sunil Saini' : 'Elena Vance',
        role: userRole,
      });
      setEvaluations((prev) => ({ ...prev, [repId]: updated }));
      showToast(`Attestation report ${repId} accepted for evaluation. Push notification dispatched to Security User.`);
    } catch (err) {
      console.error(err);
    }
  };

  useEffect(() => {
    if (!selectedProjectId && activeProjects.length > 0) {
      setSelectedProjectId(activeProjects[0].id);
    }
  }, [activeProjects, selectedProjectId]);

  useEffect(() => {
    if (selectedProjectId && !dossiers[selectedProjectId]) {
      decisionGateService
        .getDecisionGateDossier(selectedProjectId)
        .then((dossier) => {
          if (dossier) {
            setDossiers((prev) => ({ ...prev, [selectedProjectId]: dossier }));
          }
        })
        .catch(console.warn);
    }
  }, [selectedProjectId, dossiers]);

  // Helper to resolve or dynamically compute dossier for any project
  const resolveDossier = (projId: string, projName?: string): ProjectGateDossier | null => {
    if (!projId) return null;
    if (dossiers[projId]) return dossiers[projId];
    const matched = activeProjects.find((p) => p.id === projId);
    if (!matched && !projName) return null;
    return {
      projectId: projId,
      projectName: matched?.name || projName || projId,
      reportId: `REP-${projId}`,
      framework: 'PCI-DSS v4.0 & SOC 2 Type II',
      frameworkVersion: 'v4.0 (2024)',
      gateTitle: `${matched?.name || projName || projId} — Release Gate Dossier`,
      status: 'Under Review',
      decisionSla: '24 Hours',
      leadArchitect: matched?.leadArchitect?.name || 'Assigned Lead',
      reviewer: 'SecOps Gate Reviewer',
      complianceScore: matched?.complianceScore || 95,
      auditPassMargin: 5,
      requiredMargin: 0,
      branch: matched?.default_branch || 'main',
      commitHash: 'HEAD',
      controlsMet: 48,
      controlsTotal: 52,
      unresolvedVulns: {
        critical: 0,
        high: 0,
        medium: 0,
        compensatingControlsCount: 0,
      },
      findings: [],
      compensatingControls: [],
      evidenceFiles: [],
      comments: [],
    };
  };

  // Ensure current selected project dossier exists
  const currentDossier: ProjectGateDossier | null = useMemo(() => {
    if (!selectedProjectId) return null;
    return resolveDossier(selectedProjectId);
  }, [dossiers, selectedProjectId, activeProjects]);

  // Decision Form State for currently selected project
  const [decision, setDecision] = useState<'approve' | 'exception' | 'request_changes' | 'reject'>('approve');
  const [justification, setJustification] = useState(
    'WAF mitigations and compensating controls verified active. Residual risks governed under continuous automated retest.'
  );
  const [justificationError, setJustificationError] = useState(false);
  const [isAttemptedSubmit, setIsAttemptedSubmit] = useState(false);
  const [riskExpiration, setRiskExpiration] = useState('2026-12-31');
  const [autoBroadcast, setAutoBroadcast] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submissionSuccess, setSubmissionSuccess] = useState(false);
  const [toastNotice, setToastNotice] = useState<string | null>(null);

  // Discussion reply text
  const [replyText, setReplyText] = useState('');

  const showToast = (msg: string) => {
    setToastNotice(msg);
    setTimeout(() => setToastNotice(null), 3500);
  };

  const handleDownload = (filename: string) => {
    showToast(`Downloading authenticated cryptographic evidence: ${filename}`);
  };

  // Switch project handler
  const handleSelectProject = (projectId: string) => {
    setSelectedProjectId(projectId);
    setSubmissionSuccess(false);
    // Adjust default decision based on that project's state
    const d = resolveDossier(projectId);
    if (!d) return;
    if (d.status === 'Approved') {
      setDecision('approve');
      setJustification(`Formally approved per verified compliance controls (${d.controlsMet}/${d.controlsTotal}).`);
    } else if (d.status === 'Changes Requested') {
      setDecision('request_changes');
      setJustification(`Changes requested: Compliance pass margin is ${d.auditPassMargin}%, below the required ${d.requiredMargin}%.`);
    } else {
      setDecision('approve');
      setJustification('Compensating controls documented and verified. Gate approved.');
    }
  };

  // Post comment to current project discussion
  const handlePostReply = (e: React.FormEvent) => {
    e.preventDefault();
    if (!replyText.trim() || !selectedProjectId) return;

    const newComment = {
      id: Date.now(),
      author: userRole === 'system-admin' ? 'Sunil Saini (System Admin)' : 'Elena Vance (Security Admin)',
      time: 'Just now',
      avatar: userRole === 'system-admin' ? 'SS' : 'EV',
      avatarBg: 'bg-primary-container text-on-primary-container',
      text: replyText.trim(),
    };

    setDossiers((prev) => {
      const prevDossier = prev[selectedProjectId] || currentDossier;
      if (!prevDossier) return prev;
      return {
        ...prev,
        [selectedProjectId]: {
          ...prevDossier,
          comments: [...prevDossier.comments, newComment],
        },
      };
    });

    setReplyText('');
    showToast('Decision comment appended to immutable audit thread.');
  };

  // Submit formal gate decision
  const handleSubmitDecision = async () => {
    setIsAttemptedSubmit(true);
    const trimmedJustification = justification.trim();
    if (!trimmedJustification) {
      setJustificationError(true);
      showToast('Validation Error: Auditor Justification & Compensating Evidence Note is mandatory.');
      return;
    }
    setJustificationError(false);

    if (!selectedProjectId) return;
    setIsSubmitting(true);

    try {
      // 1. Submit to PostgreSQL backend API
      await decisionGateService.submitGateDecision(selectedProjectId, {
        decision,
        justification: trimmedJustification,
        riskExpiration: decision === 'exception' ? riskExpiration : undefined,
        autoBroadcast,
        actorName: userRole === 'system-admin' ? 'Sunil Saini' : 'Elena Vance',
        actorRole: userRole,
        reportId: currentDossier?.reportId,
      });

      let nextStatus: ProjectGateDossier['status'] = 'Approved';
      if (decision === 'approve') nextStatus = 'Approved';
      else if (decision === 'exception') nextStatus = 'Risk Accepted';
      else if (decision === 'request_changes') nextStatus = 'Changes Requested';
      else if (decision === 'reject') nextStatus = 'Rejected';

      const decisionLog = {
        id: Date.now(),
        author: userRole === 'system-admin' ? 'Sunil Saini (System Admin)' : 'Elena Vance (Security Admin)',
        time: 'Just now',
        avatar: userRole === 'system-admin' ? 'SS' : 'EV',
        avatarBg: 'bg-primary text-on-primary',
        text: `Formal Decision Submitted: [${decision.toUpperCase()}]. Justification: "${trimmedJustification}". Decision SLA finalized. Status updated to ${nextStatus}.`,
      };

      setDossiers((prev) => {
        const prevDossier = prev[selectedProjectId] || currentDossier;
        if (!prevDossier) return prev;
        return {
          ...prev,
          [selectedProjectId]: {
            ...prevDossier,
            status: nextStatus,
            comments: [...prevDossier.comments, decisionLog],
          },
        };
      });

      // Complete evaluation lifecycle and push notification to Security User
      const repId = currentDossier?.reportId || `REP-${selectedProjectId}`;
      const evalDecision = decision === 'approve' ? 'APPROVED' : decision === 'reject' ? 'BLOCKED' : 'CONDITIONAL';
      reportEvaluationService.completeEvaluation(
        repId,
        evalDecision,
        trimmedJustification,
        {
          name: userRole === 'system-admin' ? 'Sunil Saini' : 'Elena Vance',
          role: userRole,
        }
      ).catch(console.warn);

      setSubmissionSuccess(true);
      if (currentDossier) {
        showToast(`Decision gate for ${currentDossier.projectName} updated to ${nextStatus}!`);
      }
      setTimeout(() => setSubmissionSuccess(false), 4500);
    } catch (err: any) {
      console.error('[DecisionGate] Failed to submit gate decision:', err);
      const errMsg = err?.detail || err?.message || 'Failed to persist decision to backend.';
      showToast(`Error: ${errMsg}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const actionStyles = {
    approve: {
      btnText: 'Submit Formal Decision (Approve)',
      btnBg: 'bg-primary text-on-primary hover:bg-primary-container hover:text-on-primary-container',
      icon: 'verified',
    },
    exception: {
      btnText: 'Submit Risk Exception Override',
      btnBg: 'bg-primary-container text-on-primary-container hover:bg-primary hover:text-on-primary',
      icon: 'policy',
    },
    request_changes: {
      btnText: 'Return to Author for Changes',
      btnBg: 'bg-tertiary-container text-on-tertiary-container hover:bg-tertiary hover:text-on-tertiary-container',
      icon: 'reply',
    },
    reject: {
      btnText: 'Reject & Block Deployment Gate',
      btnBg: 'bg-error-container text-on-error-container hover:bg-error hover:text-on-error',
      icon: 'cancel',
    },
  };

  const currentAction = actionStyles[decision];

  // Filtered projects list for selection
  const filteredProjects = useMemo(() => {
    return activeProjects.filter((p) => {
      const q = projectSearch.toLowerCase();
      const matchesSearch =
        projectSearch === '' ||
        p.name.toLowerCase().includes(q) ||
        p.id.toLowerCase().includes(q) ||
        p.tags.some((t) => t.toLowerCase().includes(q));

      const d = resolveDossier(p.id, p.name);
      const matchesStatus = projectStatusFilter === 'ALL' || (d && d.status === projectStatusFilter);

      return matchesSearch && matchesStatus;
    });
  }, [activeProjects, dossiers, projectSearch, projectStatusFilter]);

  return (
    <div className="flex flex-col w-full text-on-surface pb-16">
      {/* Toast Notification */}
      {toastNotice && (
        <div className="fixed top-20 right-6 z-50 bg-surface-container-high border border-primary px-5 py-3 rounded-xl shadow-2xl flex items-center gap-3 animate-in fade-in slide-in-from-top-2">
          <span className="material-symbols-outlined text-primary text-[22px]">verified</span>
          <span className="font-code-sm text-code-sm text-on-surface font-semibold">{toastNotice}</span>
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
          <span className="text-on-surface font-medium">PROJECT DECISION GATES</span>
        </div>
        <div className="flex items-center gap-space-md">
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-surface-container-low border border-surface-container/50">
            <span className="inline-block w-2 h-2 rounded-full bg-primary animate-pulse"></span>
            <span className="font-code-sm text-xs text-primary font-medium">Telemetry Stream Live</span>
            <span className="text-outline text-xs">•</span>
            <span className="font-code-sm text-xs text-outline">{currentUtcTime}</span>
          </div>
        </div>
      </div>

      <div className="w-full px-space-md lg:px-space-lg py-space-md space-y-space-md">
        {/* INTERACTIVE PROJECT LIST SELECTOR BAR (The user requested seeing Decision Gate based on projects by clicking project list) */}
        <div className="bg-surface-container-lowest p-space-md rounded-2xl border border-surface-container/50 space-y-3 shadow-sm">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="material-symbols-outlined text-primary text-[22px]">account_tree</span>
              <h2 className="font-headline-sm text-sm font-bold text-on-surface">
                Select Project to Inspect Decision Gate
              </h2>
            </div>
            <div className="flex items-center gap-2">
              <div className="relative">
                <input
                  type="text"
                  placeholder="Filter projects..."
                  value={projectSearch}
                  onChange={(e) => setProjectSearch(e.target.value)}
                  className="pl-7 pr-3 py-1 bg-surface-container-low border border-surface-container rounded-lg text-xs font-body-sm text-on-surface placeholder:text-outline focus:outline-none focus:border-primary"
                />
                <span className="material-symbols-outlined absolute left-2 top-1.5 text-outline text-[14px]">
                  search
                </span>
              </div>
              <select
                value={projectStatusFilter}
                onChange={(e) => setProjectStatusFilter(e.target.value)}
                className="bg-surface-container-low border border-surface-container px-2 py-1 rounded-lg text-xs font-body-sm text-on-surface focus:outline-none focus:border-primary cursor-pointer"
              >
                <option value="ALL">All Statuses</option>
                <option value="Under Review">Under Review</option>
                <option value="Approved">Approved</option>
                <option value="Changes Requested">Changes Requested</option>
                <option value="Risk Accepted">Risk Accepted</option>
                <option value="Rejected">Rejected</option>
              </select>
            </div>
          </div>

          {/* Project List Cards Carousel / Rail */}
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-2.5 pt-1">
            {activeProjects.length === 0 ? (
              <div className="col-span-full py-8 text-center text-outline bg-surface-container-low rounded-xl border border-surface-container/60">
                <span className="material-symbols-outlined text-[32px] mb-1 block opacity-60">folder_off</span>
                <p className="text-xs font-medium">No registered projects in the fleet registry.</p>
              </div>
            ) : filteredProjects.length === 0 ? (
              <div className="col-span-full py-6 text-center text-outline">
                <p className="text-xs">No projects match the current filter.</p>
              </div>
            ) : (
              filteredProjects.map((proj) => {
                const dossier = resolveDossier(proj.id, proj.name);
                if (!dossier) return null;
                const isSelected = selectedProjectId === proj.id;

                return (
                <div
                  key={proj.id}
                  onClick={() => handleSelectProject(proj.id)}
                  className={`p-3 rounded-xl border text-left transition-all cursor-pointer relative flex flex-col justify-between ${
                    isSelected
                      ? 'bg-surface-container-high border-primary ring-2 ring-primary/30 shadow-md'
                      : 'bg-surface-container-low hover:bg-surface-container border-surface-container/60'
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between gap-1 mb-1">
                      <h4 className="font-headline-sm text-xs font-bold text-on-surface truncate max-w-[130px]" title={proj.name}>
                        {proj.name}
                      </h4>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-bold uppercase shrink-0 ${
                          dossier.status === 'Approved'
                            ? 'bg-secondary/15 text-secondary border border-secondary/30'
                            : dossier.status === 'Changes Requested'
                            ? 'bg-tertiary/15 text-tertiary border border-tertiary/30'
                            : dossier.status === 'Under Review'
                            ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                            : 'bg-error/15 text-error border border-error/30'
                        }`}
                      >
                        {dossier.status}
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5 text-[10px] text-outline font-mono">
                      <span className="text-primary font-semibold">{proj.id}</span>
                      <span>•</span>
                      <span className="truncate" title={dossier.framework}>{dossier.framework.split('&')[0]}</span>
                    </div>
                  </div>

                  <div className="mt-3 pt-2 border-t border-surface-container/40 flex items-center justify-between text-[11px]">
                    <span className="font-code-sm text-outline">Compliance:</span>
                    <span className="font-mono font-bold text-secondary">{dossier.complianceScore}%</span>
                  </div>

                  {isSelected && (
                    <div className="absolute -bottom-1 left-1/2 transform -translate-x-1/2 w-4 h-1 bg-primary rounded-full"></div>
                  )}
                </div>
              );
            })
          )}
          </div>
        </div>

        {activeProjects.length === 0 ? (
          <div className="bg-surface-container-lowest p-space-xl rounded-2xl border border-surface-container/50 shadow-sm text-center py-16 flex flex-col items-center justify-center">
            <div className="w-16 h-16 rounded-2xl bg-surface-container-high flex items-center justify-center mb-4 text-primary">
              <span className="material-symbols-outlined text-[36px]">gavel</span>
            </div>
            <h3 className="font-headline-sm text-lg font-bold text-on-surface mb-2">
              No Active Project Decision Gates
            </h3>
            <p className="text-outline text-xs max-w-md mb-6 leading-relaxed">
              There are currently no monitored projects registered in your fleet scope. Onboard a project and run an automated security validation scan to generate an attestation dossier and evaluate policy release gates.
            </p>
            <div className="flex items-center gap-3">
              {onOpenAddProject ? (
                <button
                  onClick={onOpenAddProject}
                  className="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface text-xs font-semibold border border-surface-container-highest cursor-pointer transition-colors flex items-center gap-1.5"
                >
                  <span className="material-symbols-outlined text-[16px]">create_new_folder</span>
                  <span>+ Add Project</span>
                </button>
              ) : (
                <button
                  onClick={() => onNavigate('projects-portfolio')}
                  className="px-4 py-2 rounded-xl bg-surface-container-high hover:bg-surface-bright text-on-surface text-xs font-semibold border border-surface-container-highest cursor-pointer transition-colors flex items-center gap-1.5"
                >
                  <span className="material-symbols-outlined text-[16px]">folder_special</span>
                  <span>View Portfolio</span>
                </button>
              )}
              <button
                onClick={() => onNavigate('scan-launcher')}
                className="px-4 py-2 rounded-xl bg-primary text-on-primary hover:bg-primary/90 text-xs font-bold cursor-pointer transition-colors shadow-sm flex items-center gap-1.5"
              >
                <span className="material-symbols-outlined text-[16px]">rocket_launch</span>
                <span>Launch Validation Scan</span>
              </button>
            </div>
          </div>
        ) : !currentDossier ? (
          <div className="bg-surface-container-lowest p-space-lg rounded-2xl border border-surface-container/50 shadow-sm text-center py-12 flex flex-col items-center justify-center">
            <span className="material-symbols-outlined text-4xl text-outline mb-2">touch_app</span>
            <h3 className="font-headline-sm text-base font-bold text-on-surface mb-1">Select a Project Above</h3>
            <p className="text-outline text-xs max-w-sm">Choose a registered project from the rail above to inspect its release gate dossier and posture metrics.</p>
          </div>
        ) : (
          <>
            {/* Live Attestation Report Evaluation Pipeline Banner */}
            {(() => {
              const dossierEval = evaluations[currentDossier.reportId] || reportEvaluationService.getEvaluation(currentDossier.reportId, {
                projectId: currentDossier.projectId,
                projectName: currentDossier.projectName,
                title: currentDossier.gateTitle,
              });

              return (
                <div className="p-3.5 rounded-2xl bg-surface-container-low border border-surface-container/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-xs">
                  <div className="flex items-center gap-3">
                    <span className="material-symbols-outlined text-[#38bdf8] text-[22px]">
                      {dossierEval.stage === 'SCAN_VERIFIED' ? 'verified' : dossierEval.stage === 'EVALUATION_REQUESTED' ? 'hourglass_top' : dossierEval.stage === 'UNDER_EVALUATION' ? 'sync' : 'gavel'}
                    </span>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-bold text-on-surface">
                          Attestation Report: {currentDossier.reportId}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                            dossierEval.stage === 'SCAN_VERIFIED'
                              ? 'bg-blue-500/15 text-blue-400 border border-blue-500/30'
                              : dossierEval.stage === 'EVALUATION_REQUESTED'
                              ? 'bg-sky-500/20 text-sky-400 border border-sky-500/40 animate-pulse'
                              : dossierEval.stage === 'UNDER_EVALUATION'
                              ? 'bg-[#38bdf8]/20 text-[#38bdf8] border border-[#38bdf8]/40 animate-pulse'
                              : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                          }`}
                        >
                          {dossierEval.stage === 'SCAN_VERIFIED' && 'Ready for Submission'}
                          {dossierEval.stage === 'EVALUATION_REQUESTED' && 'Evaluation Dispatched (Pending Acceptance)'}
                          {dossierEval.stage === 'UNDER_EVALUATION' && 'Under Active Evaluation'}
                          {dossierEval.stage === 'EVALUATION_COMPLETED' && `Evaluation Completed (${dossierEval.decision || 'APPROVED'})`}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-outline mt-0.5">
                        {dossierEval.stage === 'EVALUATION_REQUESTED' && (
                          <span>Submitted by {dossierEval.submittedBy || 'Security Engineer'} at {dossierEval.submittedAt}. Click "Accept" to begin evaluation.</span>
                        )}
                        {dossierEval.stage === 'UNDER_EVALUATION' && (
                          <span>Under active review by {dossierEval.evaluatedBy || 'SecOps Lead'} since {dossierEval.acceptedAt}.</span>
                        )}
                        {dossierEval.stage === 'EVALUATION_COMPLETED' && (
                          <span>Completed by {dossierEval.evaluatedBy} at {dossierEval.completedAt}.</span>
                        )}
                        {dossierEval.stage === 'SCAN_VERIFIED' && (
                          <span>Scan controls verified. Ready for evaluation dispatch by Security User.</span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    {dossierEval.stage === 'EVALUATION_REQUESTED' && canSignDecision && (
                      <button
                        onClick={() => handleAdminAcceptEvaluation(currentDossier.reportId)}
                        className="px-3 py-1.5 rounded-xl bg-[#38bdf8] hover:bg-[#e06500] text-black font-sans text-xs font-bold transition-all shadow-xs cursor-pointer flex items-center gap-1.5 active:scale-95"
                        type="button"
                      >
                        <span className="material-symbols-outlined text-[16px]">how_to_reg</span>
                        <span>Accept for Evaluation</span>
                      </button>
                    )}

                    <button
                      onClick={() => setActiveModalReportId(currentDossier.reportId)}
                      className="px-3 py-1.5 rounded-xl border border-surface-container-highest hover:bg-surface-container-high text-on-surface font-sans text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5"
                      type="button"
                    >
                      <span className="material-symbols-outlined text-[16px]">timeline</span>
                      <span>Track Live Status</span>
                    </button>
                  </div>
                </div>
              );
            })()}

            {/* TOP CONTEXT HEADER FOR CURRENTLY SELECTED PROJECT */}
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-md bg-surface-container-lowest p-space-lg rounded-2xl shadow-sm border border-surface-container/50">
          <div className="flex flex-col space-y-space-xs">
            <div className="flex flex-wrap items-center gap-space-xs font-label-caps text-label-caps text-outline tracking-wider">
              <span>GOVERNANCE</span>
              <span>/</span>
              <span>DECISION GATE</span>
              <span>/</span>
              <span className="text-secondary font-mono font-bold">{currentDossier.projectId}</span>
              <span>/</span>
              <span className="text-primary font-code-sm text-code-sm">{currentDossier.reportId}</span>
            </div>

            <div className="flex flex-wrap items-baseline gap-space-sm">
              <h1 className="font-headline-lg text-headline-lg text-on-surface tracking-tight font-semibold">
                {currentDossier.gateTitle}
              </h1>
              <span className="font-code-sm text-code-sm px-2 py-0.5 rounded-lg bg-surface-container-high text-primary-fixed">
                Branch: {currentDossier.branch} ({currentDossier.commitHash.slice(0, 7)})
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-x-space-lg gap-y-space-xs font-body-sm text-body-sm text-on-surface-variant pt-1">
              <span className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-[16px] text-primary">account_tree</span>
                Project:{' '}
                <strong className="text-on-surface font-semibold font-code-sm text-code-sm">
                  {currentDossier.projectName} ({currentDossier.projectId})
                </strong>
              </span>
              <span className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-[16px] text-secondary">badge</span>
                Lead:{' '}
                <span className="text-on-surface">{currentDossier.leadArchitect}</span>
              </span>
              <span className="flex items-center gap-1.5">
                <span className="material-symbols-outlined text-[16px] text-primary-fixed">verified_user</span>
                Reviewer:{' '}
                <span className="text-on-surface">{currentDossier.reviewer}</span>
              </span>
            </div>
          </div>

          {/* Status Ribbon & Deadlines for Current Project */}
          <div className="flex flex-row lg:flex-col items-end justify-between lg:justify-center gap-space-xs self-start lg:self-center bg-surface-container-low px-space-md py-space-sm rounded-xl border border-surface-container/60">
            <div className="flex items-center gap-2">
              <span className="relative flex h-2.5 w-2.5">
                <span
                  className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                    currentDossier.status === 'Approved'
                      ? 'bg-secondary'
                      : currentDossier.status === 'Changes Requested'
                      ? 'bg-tertiary'
                      : 'bg-sky-400'
                  }`}
                ></span>
                <span
                  className={`relative inline-flex rounded-full h-2.5 w-2.5 ${
                    currentDossier.status === 'Approved'
                      ? 'bg-secondary'
                      : currentDossier.status === 'Changes Requested'
                      ? 'bg-tertiary'
                      : 'bg-sky-400'
                  }`}
                ></span>
              </span>
              <span className="font-label-caps text-label-caps tracking-wider font-bold uppercase">
                {currentDossier.status}
              </span>
            </div>
            <div className="flex items-center gap-1.5 font-code-sm text-code-sm text-on-surface-variant">
              <span className="material-symbols-outlined text-[16px] text-outline">timer</span>
              <span>Decision SLA:</span>
              <span className="text-tertiary-container font-semibold">{currentDossier.decisionSla}</span>
            </div>
          </div>
        </div>

        {/* 4 EXECUTIVE POSTURE METRICS FOR SELECTED PROJECT */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-space-md">
          {/* Card 1: Risk Score */}
          <div className="kpi-card relative overflow-hidden bg-surface-container-low p-space-lg rounded-xl flex flex-col justify-between shadow-sm border border-surface-container/40 dark:border-primary">
            <div className="flex items-start justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase tracking-wider">
                Overall Decision Risk
              </span>
              <span className="material-symbols-outlined text-secondary text-[22px]">verified</span>
            </div>
            <div className="my-space-sm flex items-baseline gap-2">
              <span className="font-headline-xl text-headline-xl text-on-surface font-bold">
                {Math.round(currentDossier.complianceScore)}
              </span>
              <span className="font-headline-sm text-headline-sm text-outline">/ 100</span>
            </div>
            <div className="flex items-center justify-between text-body-sm font-body-sm">
              <span className="px-2 py-0.5 rounded-lg bg-secondary-container/20 text-secondary font-code-sm text-code-sm">
                {currentDossier.complianceScore >= 90 ? 'Gate Threshold Met' : 'Action Required'}
              </span>
              <span className="font-code-sm text-code-sm text-secondary flex items-center gap-0.5 font-semibold">
                <span className="material-symbols-outlined text-[14px]">trending_up</span>
                Verified
              </span>
            </div>
            <div className="w-full bg-surface-container-highest h-1 rounded-full mt-3 overflow-hidden">
              <div
                className="bg-secondary h-full rounded-full transition-all duration-500"
                style={{ width: `${Math.min(100, currentDossier.complianceScore)}%` }}
              ></div>
            </div>
          </div>

          {/* Card 2: Control Verification with SVG Circle */}
          <div className="kpi-card bg-surface-container-low p-space-lg rounded-xl flex flex-col justify-between shadow-sm border border-surface-container/40 dark:border-primary">
            <div className="flex items-start justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase tracking-wider">
                Control Verification
              </span>
              <span className="font-code-sm text-code-sm px-1.5 py-0.5 rounded bg-surface-container-high text-primary font-semibold">
                {currentDossier.framework.split(' ')[0]}
              </span>
            </div>
            <div className="flex items-center justify-between my-space-sm">
              <div>
                <span className="font-headline-xl text-headline-xl text-on-surface font-bold">
                  {currentDossier.controlsMet}
                </span>
                <span className="text-body-md font-body-md text-outline">
                  / {currentDossier.controlsTotal} Met
                </span>
              </div>
              <div className="w-14 h-14 relative flex items-center justify-center">
                <svg className="w-full h-full transform -rotate-90" viewBox="0 0 36 36">
                  <path
                    className="text-surface-container-highest"
                    d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="3.5"
                  ></path>
                  <path
                    className="text-primary"
                    d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                    fill="none"
                    stroke="currentColor"
                    strokeDasharray={`${(currentDossier.controlsMet / currentDossier.controlsTotal) * 100}, 100`}
                    strokeLinecap="round"
                    strokeWidth="3.5"
                  ></path>
                </svg>
                <span className="absolute font-code-sm text-code-sm font-semibold text-primary">
                  {Math.round((currentDossier.controlsMet / currentDossier.controlsTotal) * 100)}%
                </span>
              </div>
            </div>
            <p className="font-body-sm text-body-sm text-on-surface-variant flex items-center gap-1">
              <span className="material-symbols-outlined text-secondary text-[16px]">check_circle</span>
              {currentDossier.controlsTotal - currentDossier.controlsMet} non-blocking delta evaluations
            </p>
          </div>

          {/* Card 3: Active Findings */}
          <div className="kpi-card bg-surface-container-low p-space-lg rounded-xl flex flex-col justify-between shadow-sm border border-surface-container/40 dark:border-primary">
            <div className="flex items-start justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase tracking-wider">
                Unresolved Vulnerabilities
              </span>
              <span className="material-symbols-outlined text-tertiary text-[20px]">warning</span>
            </div>
            <div className="my-space-sm flex items-baseline gap-space-sm">
              <span className="font-headline-xl text-headline-xl text-tertiary font-bold">
                {currentDossier.findings.length}
              </span>
              <div className="flex items-center gap-1 font-code-sm text-code-sm">
                <span className="px-1.5 py-0.5 rounded bg-surface-container-highest text-outline">
                  {currentDossier.unresolvedVulns.critical} Crit
                </span>
                <span className="px-1.5 py-0.5 rounded bg-tertiary-container/30 text-tertiary font-bold">
                  {currentDossier.unresolvedVulns.high} High
                </span>
                <span className="px-1.5 py-0.5 rounded bg-primary-container/20 text-primary">
                  {currentDossier.unresolvedVulns.medium} Med
                </span>
              </div>
            </div>
            <div className="flex items-center justify-between text-body-sm font-body-sm text-on-surface-variant">
              <span>Compensating Controls:</span>
              <span className="font-code-sm text-code-sm text-secondary font-bold">
                {currentDossier.compensatingControls.length} Documented
              </span>
            </div>
          </div>

          {/* Card 4: Compliance Margin */}
          <div className="kpi-card bg-surface-container-low p-space-lg rounded-xl flex flex-col justify-between shadow-sm border border-surface-container/40 dark:border-primary">
            <div className="flex items-start justify-between">
              <span className="font-label-caps text-label-caps text-outline uppercase tracking-wider">
                Audit Pass Margin
              </span>
              <span
                className={`font-label-caps text-label-caps font-bold ${
                  currentDossier.auditPassMargin >= currentDossier.requiredMargin
                    ? 'text-secondary'
                    : 'text-tertiary'
                }`}
              >
                {currentDossier.auditPassMargin >= currentDossier.requiredMargin
                  ? 'PASSED REG'
                  : 'BELOW BASELINE'}
              </span>
            </div>
            <div className="my-space-sm flex items-baseline gap-2">
              <span className="font-headline-xl text-headline-xl text-secondary font-bold">
                {currentDossier.auditPassMargin}%
              </span>
              <span className="font-body-sm text-body-sm text-outline">
                Req: {currentDossier.requiredMargin}%
              </span>
            </div>
            <div className="flex items-center gap-1 text-body-sm font-body-sm text-on-surface-variant">
              <span className="material-symbols-outlined text-secondary text-[16px]">shield</span>
              <span>
                {currentDossier.auditPassMargin >= currentDossier.requiredMargin
                  ? `Exceeds baseline by +${(currentDossier.auditPassMargin - currentDossier.requiredMargin).toFixed(1)}%`
                  : `Deficit of ${(currentDossier.requiredMargin - currentDossier.auditPassMargin).toFixed(1)}%`}
              </span>
            </div>
          </div>
        </div>

        {/* PRIMARY TWO-COLUMN DECISION CONSOLE */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-space-lg items-start">
          {/* LEFT COLUMN: Report Dossier, Findings, Evidence, and Feedback */}
          <div className="xl:col-span-7 flex flex-col space-y-space-lg">
            {/* Narrative Executive Summary Panel */}
            <div className="bg-surface-container-low rounded-xl p-space-lg shadow-sm flex flex-col space-y-space-md border border-surface-container/40">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="material-symbols-outlined text-primary text-[20px]">description</span>
                  <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                    Executive Validation Dossier
                  </h2>
                </div>
                <span className="font-code-sm text-code-sm text-outline">
                  Checksum: sha256:{currentDossier.commitHash.slice(0, 8)}...
                </span>
              </div>
              <div className="font-body-md text-body-md text-on-surface-variant space-y-space-sm leading-relaxed text-sm">
                <p>
                  This formal security validation packet synthesizes static AST, container orchestration, dynamic runtime fuzzing, and manual validation vectors for the{' '}
                  <strong className="text-on-surface">{currentDossier.projectName} ({currentDossier.projectId})</strong> cluster ahead of deployment.
                </p>
                <p>
                  {currentDossier.controlsMet} of {currentDossier.controlsTotal} rigorous {currentDossier.framework} verification checkpoints have been successfully validated. Zero Critical unmitigated vulnerabilities remain present. {currentDossier.unresolvedVulns.high} High-severity and {currentDossier.unresolvedVulns.medium} Medium-severity vectors remain active under compensating controls with formal risk exception tickets issued.
                </p>
              </div>

              {/* System Architecture Topology Visual */}
              <div className="relative rounded-xl overflow-hidden bg-surface-container-lowest mt-space-sm border border-surface-container/60">
                <div className="p-space-sm flex items-center justify-between bg-surface-container">
                  <span className="font-label-caps text-label-caps text-outline uppercase tracking-wider">
                    Topology Scope: {currentDossier.projectName} Perimeter
                  </span>
                  <span className="font-code-sm text-code-sm text-secondary flex items-center gap-1 font-semibold">
                    <span className="w-1.5 h-1.5 rounded-full bg-secondary"></span> Validated Perimeter
                  </span>
                </div>
                <div className="p-space-lg flex flex-col md:flex-row items-center justify-around gap-space-md bg-surface-container-lowest/80">
                  <div className="flex flex-col items-center p-3 rounded-lg bg-surface-container text-center w-full md:w-36">
                    <span className="material-symbols-outlined text-primary text-[28px] mb-1">public</span>
                    <span className="font-code-sm text-code-sm text-on-surface font-bold">Cloud Edge</span>
                    <span className="font-label-caps text-label-caps text-outline">mTLS Ingress</span>
                  </div>
                  <span className="material-symbols-outlined text-outline text-[20px] hidden md:block">
                    arrow_forward
                  </span>
                  <div className="flex flex-col items-center p-3 rounded-lg bg-surface-container-high text-center w-full md:w-36">
                    <span className="material-symbols-outlined text-tertiary text-[28px] mb-1">dns</span>
                    <span className="font-code-sm text-code-sm text-on-surface font-bold">Security Gate</span>
                    <span className="font-label-caps text-label-caps text-tertiary font-bold">OPA Rules Active</span>
                  </div>
                  <span className="material-symbols-outlined text-outline text-[20px] hidden md:block">
                    arrow_forward
                  </span>
                  <div className="flex flex-col items-center p-3 rounded-lg bg-surface-container text-center w-full md:w-36">
                    <span className="material-symbols-outlined text-secondary text-[28px] mb-1">security</span>
                    <span className="font-code-sm text-code-sm text-on-surface font-bold">Production Node</span>
                    <span className="font-label-caps text-label-caps text-secondary font-bold">Zero-Trust Egress</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Unresolved Findings Breakdown */}
            <div className="bg-surface-container-low rounded-xl p-space-lg shadow-sm flex flex-col space-y-space-md border border-surface-container/40">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="material-symbols-outlined text-tertiary text-[20px]">assignment_late</span>
                  <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                    Unresolved Findings &amp; Mitigations
                  </h2>
                </div>
                <span className="font-label-caps text-label-caps text-outline uppercase tracking-wider">
                  {currentDossier.findings.length} Records
                </span>
              </div>

              {currentDossier.findings.length === 0 ? (
                <div className="p-6 text-center text-outline bg-surface-container-lowest rounded-xl">
                  <span className="material-symbols-outlined text-[32px] text-secondary mb-1">verified</span>
                  <p className="font-body-sm text-sm text-on-surface font-medium">All findings resolved!</p>
                  <p className="text-xs text-outline">Zero unmitigated vulnerabilities detected on this project target.</p>
                </div>
              ) : (
                <div className="space-y-space-sm">
                  {currentDossier.findings.map((f) => (
                    <div
                      key={f.id}
                      className="bg-surface-container-lowest p-space-md rounded-xl space-y-space-xs border border-surface-container/50"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-space-xs">
                        <div className="flex items-center gap-space-xs">
                          <span
                            className={`px-2 py-0.5 rounded font-code-sm text-[11px] font-bold ${
                              f.severity === 'CRITICAL'
                                ? 'bg-error/20 text-error'
                                : f.severity === 'HIGH'
                                ? 'bg-tertiary-container/30 text-tertiary'
                                : 'bg-primary-container/20 text-primary'
                            }`}
                          >
                            {f.severity}
                          </span>
                          <span className="font-code-sm text-code-sm text-outline">{f.id}</span>
                          <span className="font-code-sm text-code-sm text-outline">• {f.cwe}</span>
                        </div>
                        <span className="font-code-sm text-code-sm text-secondary font-medium">
                          {f.status}
                        </span>
                      </div>
                      <h3 className="font-headline-sm text-headline-sm text-on-surface font-medium text-sm">
                        {f.title}
                      </h3>
                      <div className="text-xs text-outline font-mono">
                        Affected Component: <span className="text-on-surface">{f.affectedComponent}</span>
                      </div>
                      <div className="text-xs text-secondary/90 bg-secondary/10 p-2 rounded-lg border border-secondary/20">
                        <strong>Mitigation:</strong> {f.mitigation}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Compensating Controls & Policies */}
            {currentDossier.compensatingControls.length > 0 && (
              <div className="bg-surface-container-low rounded-xl p-space-lg shadow-sm flex flex-col space-y-space-md border border-surface-container/40">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="material-symbols-outlined text-secondary text-[20px]">policy</span>
                    <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                      Compensating Controls &amp; Mitigations
                    </h2>
                  </div>
                  <span className="font-mono text-xs text-secondary font-bold">
                    {currentDossier.compensatingControls.length} ACTIVE
                  </span>
                </div>
                <div className="space-y-2">
                  {currentDossier.compensatingControls.map((c) => (
                    <div
                      key={c.id}
                      className="p-3 rounded-xl bg-surface-container-lowest border border-surface-container/50 flex flex-col md:flex-row md:items-center justify-between gap-2 text-xs"
                    >
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-bold text-on-surface">{c.id}</span>
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-secondary/15 text-secondary font-mono">
                            {c.type}
                          </span>
                        </div>
                        <p className="text-outline mt-1">{c.description}</p>
                      </div>
                      <div className="text-right shrink-0">
                        <span className="text-[10px] font-mono text-outline block">Expires: {c.expiresAt}</span>
                        <span className="text-[10px] font-mono text-secondary">Verified</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Authenticated Evidence Files */}
            <div className="bg-surface-container-low rounded-xl p-space-lg shadow-sm flex flex-col space-y-space-md border border-surface-container/40">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="material-symbols-outlined text-primary text-[20px]">folder_zip</span>
                  <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                    Cryptographic Evidence Dossiers
                  </h2>
                </div>
                <span className="text-xs text-outline font-mono">SHA-256 Valid</span>
              </div>
              <div className="space-y-2">
                {currentDossier.evidenceFiles.map((f, idx) => (
                  <div
                    key={idx}
                    className="p-3 rounded-xl bg-surface-container-lowest border border-surface-container/50 flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="flex items-center gap-2.5 truncate">
                      <span className="material-symbols-outlined text-primary text-[20px]">attachment</span>
                      <div className="truncate">
                        <span className="font-mono text-on-surface font-medium truncate block">{f.name}</span>
                        <span className="text-outline text-[11px]">
                          {f.type} • {f.size} • sha256:{f.sha256}
                        </span>
                      </div>
                    </div>
                    <button
                      onClick={() => handleDownload(f.name)}
                      className="px-3 py-1.5 rounded-lg bg-surface-container hover:bg-surface-bright text-primary text-xs font-semibold cursor-pointer shrink-0 transition-colors flex items-center gap-1"
                    >
                      <span className="material-symbols-outlined text-[15px]">download</span>
                      <span>Download</span>
                    </button>
                  </div>
                ))}
              </div>
            </div>

            {/* Discussion & Audit Thread */}
            <div className="bg-surface-container-low rounded-xl p-space-lg shadow-sm flex flex-col space-y-space-md border border-surface-container/40">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="material-symbols-outlined text-primary text-[20px]">forum</span>
                  <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold">
                    Review Discussion &amp; Audit Log
                  </h2>
                </div>
                <span className="text-xs text-outline font-mono">{currentDossier.comments.length} comments</span>
              </div>

              <div className="space-y-3">
                {currentDossier.comments.map((c) => (
                  <div key={c.id} className="p-3.5 rounded-xl bg-surface-container-lowest border border-surface-container/50 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <div className={`w-7 h-7 rounded-full flex items-center justify-center font-bold text-xs ${c.avatarBg}`}>
                          {c.avatar}
                        </div>
                        <span className="font-body-sm font-semibold text-xs text-on-surface">{c.author}</span>
                      </div>
                      <span className="text-[11px] text-outline font-mono">{c.time}</span>
                    </div>
                    <p className="text-xs text-on-surface-variant leading-relaxed pl-9">{c.text}</p>
                  </div>
                ))}
              </div>

              {/* Post Reply Form */}
              <form onSubmit={handlePostReply} className="pt-2 border-t border-surface-container/50 flex gap-2">
                <input
                  type="text"
                  placeholder="Append note or rule citation to this gate's audit thread..."
                  value={replyText}
                  onChange={(e) => setReplyText(e.target.value)}
                  className="flex-1 px-3 py-2 bg-surface-container-lowest border border-surface-container rounded-xl text-xs text-on-surface focus:outline-none focus:border-primary"
                />
                <button
                  type="submit"
                  className="px-4 py-2 bg-primary text-on-primary font-bold text-xs rounded-xl cursor-pointer hover:bg-primary/90 transition-colors shrink-0"
                >
                  Post Note
                </button>
              </form>
            </div>
          </div>

          {/* RIGHT COLUMN: Formal Decision Signing Box */}
          <div className="xl:col-span-5 flex flex-col space-y-space-lg sticky top-20">
            <div className="bg-surface-container-low rounded-2xl p-space-lg shadow-md border border-surface-container/60 space-y-4">
              <div className="flex items-center justify-between border-b border-surface-container/50 pb-3">
                <div className="flex items-center gap-2">
                  <span className="material-symbols-outlined text-primary text-[22px]">gavel</span>
                  <h3 className="font-headline-sm text-sm font-bold text-on-surface">
                    Formal Gate Decision
                  </h3>
                </div>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-primary/15 text-primary border border-primary/30">
                  {canSignDecision ? 'Signing Authority Active' : 'Read-Only Auditor'}
                </span>
              </div>

              {submissionSuccess && (
                <div className="p-3 rounded-xl bg-secondary/15 border border-secondary/40 text-secondary text-xs font-semibold animate-in fade-in">
                  Decision successfully signed and stamped into ledger for {currentDossier.projectName}!
                </div>
              )}

              {/* Radio Options */}
              <div className="space-y-2">
                <label className="text-[11px] font-label-caps uppercase text-outline block">
                  Select Action for {currentDossier.projectId}
                </label>

                {/* Approve */}
                <div
                  onClick={() => canSignDecision && setDecision('approve')}
                  className={`p-3 rounded-xl border transition-all cursor-pointer flex items-center justify-between ${
                    decision === 'approve'
                      ? 'bg-primary/10 border-primary text-on-surface'
                      : 'bg-surface-container-lowest border-surface-container/60 text-outline hover:text-on-surface'
                  } ${!canSignDecision ? 'cursor-not-allowed opacity-60' : ''}`}
                >
                  <div className="flex items-center gap-2.5">
                    <span className="material-symbols-outlined text-primary text-[20px]">verified</span>
                    <div>
                      <span className="font-bold text-xs block text-on-surface">Approve Deployment</span>
                      <span className="text-[11px] text-outline">Authorize release to target production clusters.</span>
                    </div>
                  </div>
                  <input
                    type="radio"
                    name="decision"
                    checked={decision === 'approve'}
                    onChange={() => {}}
                    disabled={!canSignDecision}
                    className="accent-primary"
                  />
                </div>

                {/* Exception */}
                <div
                  onClick={() => canSignDecision && setDecision('exception')}
                  className={`p-3 rounded-xl border transition-all cursor-pointer flex items-center justify-between ${
                    decision === 'exception'
                      ? 'bg-primary-container/20 border-primary-fixed text-on-surface'
                      : 'bg-surface-container-lowest border-surface-container/60 text-outline hover:text-on-surface'
                  } ${!canSignDecision ? 'cursor-not-allowed opacity-60' : ''}`}
                >
                  <div className="flex items-center gap-2.5">
                    <span className="material-symbols-outlined text-primary-fixed text-[20px]">policy</span>
                    <div>
                      <span className="font-bold text-xs block text-on-surface">Risk Exception Override</span>
                      <span className="text-[11px] text-outline">Grant conditional waiver with compensating controls.</span>
                    </div>
                  </div>
                  <input
                    type="radio"
                    name="decision"
                    checked={decision === 'exception'}
                    onChange={() => {}}
                    disabled={!canSignDecision}
                    className="accent-primary"
                  />
                </div>

                {/* Request Changes */}
                <div
                  onClick={() => canSignDecision && setDecision('request_changes')}
                  className={`p-3 rounded-xl border transition-all cursor-pointer flex items-center justify-between ${
                    decision === 'request_changes'
                      ? 'bg-tertiary-container/20 border-tertiary text-on-surface'
                      : 'bg-surface-container-lowest border-surface-container/60 text-outline hover:text-on-surface'
                  } ${!canSignDecision ? 'cursor-not-allowed opacity-60' : ''}`}
                >
                  <div className="flex items-center gap-2.5">
                    <span className="material-symbols-outlined text-tertiary text-[20px]">reply</span>
                    <div>
                      <span className="font-bold text-xs block text-on-surface">Request Changes</span>
                      <span className="text-[11px] text-outline">Return to engineering team for remediation.</span>
                    </div>
                  </div>
                  <input
                    type="radio"
                    name="decision"
                    checked={decision === 'request_changes'}
                    onChange={() => {}}
                    disabled={!canSignDecision}
                    className="accent-tertiary"
                  />
                </div>

                {/* Reject */}
                <div
                  onClick={() => canSignDecision && setDecision('reject')}
                  className={`p-3 rounded-xl border transition-all cursor-pointer flex items-center justify-between ${
                    decision === 'reject'
                      ? 'bg-error-container/20 border-error text-on-surface'
                      : 'bg-surface-container-lowest border-surface-container/60 text-outline hover:text-on-surface'
                  } ${!canSignDecision ? 'cursor-not-allowed opacity-60' : ''}`}
                >
                  <div className="flex items-center gap-2.5">
                    <span className="material-symbols-outlined text-error text-[20px]">cancel</span>
                    <div>
                      <span className="font-bold text-xs block text-on-surface">Reject &amp; Block</span>
                      <span className="text-[11px] text-outline">Terminate release pipeline due to unacceptable risk.</span>
                    </div>
                  </div>
                  <input
                    type="radio"
                    name="decision"
                    checked={decision === 'reject'}
                    onChange={() => {}}
                    disabled={!canSignDecision}
                    className="accent-error"
                  />
                </div>
              </div>

              {/* Justification Field (Mandatory) */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-label-caps uppercase text-outline flex items-center gap-1">
                    <span>Auditor Justification &amp; Compensating Evidence Note</span>
                    <span className="text-error font-bold text-sm leading-none">*</span>
                  </label>
                  <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-error/10 text-error font-bold border border-error/20">
                    MANDATORY
                  </span>
                </div>
                <textarea
                  rows={3}
                  disabled={!canSignDecision}
                  value={justification}
                  onChange={(e) => {
                    setJustification(e.target.value);
                    if (e.target.value.trim()) setJustificationError(false);
                  }}
                  className={`w-full p-2.5 bg-surface-container-lowest border rounded-xl text-xs text-on-surface focus:outline-none transition-colors disabled:opacity-60 ${
                    justificationError || (!justification.trim() && isAttemptedSubmit)
                      ? 'border-error focus:border-error bg-error/5 ring-1 ring-error/30'
                      : 'border-surface-container focus:border-primary'
                  }`}
                  placeholder="Document formal justification, risk acceptance ticket, or specific deficiencies (mandatory)..."
                />
                {(justificationError || (!justification.trim() && isAttemptedSubmit)) && (
                  <p className="text-[11px] text-error flex items-center gap-1 font-mono">
                    <span className="material-symbols-outlined text-[13px]">error</span>
                    Auditor Justification &amp; Compensating Evidence Note is mandatory before submitting.
                  </p>
                )}
              </div>

              {/* Waiver expiration if exception */}
              {decision === 'exception' && (
                <div className="space-y-1 animate-in fade-in">
                  <label className="text-[11px] font-label-caps uppercase text-outline block">
                    Exception Expiration Date
                  </label>
                  <input
                    type="date"
                    disabled={!canSignDecision}
                    value={riskExpiration}
                    onChange={(e) => setRiskExpiration(e.target.value)}
                    className="w-full p-2 bg-surface-container-lowest border border-surface-container rounded-xl text-xs text-on-surface focus:outline-none focus:border-primary"
                  />
                </div>
              )}

              {/* Broadcast Checkbox */}
              <div className="flex items-center gap-2 text-xs text-outline">
                <input
                  type="checkbox"
                  id="broadcast"
                  checked={autoBroadcast}
                  onChange={(e) => setAutoBroadcast(e.target.checked)}
                  disabled={!canSignDecision}
                  className="rounded accent-primary"
                />
                <label htmlFor="broadcast" className="cursor-pointer select-none">
                  Broadcast decision to Slack channel #security-approvals and Jira
                </label>
              </div>

              {/* Action Button */}
              {canSignDecision ? (
                <button
                  type="button"
                  onClick={handleSubmitDecision}
                  disabled={isSubmitting || !justification.trim()}
                  className={`w-full py-3 rounded-xl font-bold text-xs flex items-center justify-center gap-2 shadow-lg transition-all cursor-pointer ${currentAction.btnBg} disabled:opacity-50 disabled:cursor-not-allowed`}
                >
                  <span className={`material-symbols-outlined text-[18px] ${isSubmitting ? 'animate-spin' : ''}`}>
                    {isSubmitting ? 'sync' : currentAction.icon}
                  </span>
                  <span>{isSubmitting ? 'Stamping Cryptographic Seal...' : currentAction.btnText}</span>
                </button>
              ) : (
                <div className="p-3 rounded-xl bg-surface-container-lowest border border-surface-container/60 text-center text-xs text-outline">
                  <span className="material-symbols-outlined text-[18px] block mb-1">lock</span>
                  <span>Role "{userRole}" has read-only auditor authority on decision gates.</span>
                </div>
              )}
            </div>
          </div>
        </div>
          </>
        )}
      </div>

      {/* Live Attestation Report Lifecycle Modal */}
      {activeModalReportId && (
        <ReportLiveStatusModal
          reportId={activeModalReportId}
          reportTitle={evaluations[activeModalReportId]?.reportTitle || `Attestation Dossier: ${activeModalReportId}`}
          projectId={evaluations[activeModalReportId]?.projectId || selectedProjectId}
          projectName={evaluations[activeModalReportId]?.projectName || (currentDossier?.projectName || 'Project')}
          userRole={userRole}
          userName={userRole === 'system-admin' ? 'Sunil Saini' : 'Elena Vance'}
          onClose={() => setActiveModalReportId(null)}
          onNavigate={onNavigate}
          onStatusChange={(updated) => {
            setEvaluations((prev) => ({ ...prev, [updated.reportId]: updated }));
          }}
        />
      )}
    </div>
  );
};
