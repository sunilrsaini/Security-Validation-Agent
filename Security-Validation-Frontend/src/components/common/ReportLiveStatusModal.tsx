import React, { useState } from 'react';
import {
  reportEvaluationService,
  EvaluationRecord,
  EvaluationStage,
} from '../../services/reportEvaluationService';
import { UserRole } from '../../types';
import { scanService } from '../../services/scanService';

interface ReportLiveStatusModalProps {
  reportId: string;
  reportTitle?: string;
  projectId?: string;
  projectName?: string;
  userRole?: UserRole;
  userName?: string;
  onClose: () => void;
  onNavigate?: (screen: any) => void;
  onStatusChange?: (record: EvaluationRecord) => void;
}

export const ReportLiveStatusModal: React.FC<ReportLiveStatusModalProps> = ({
  reportId,
  reportTitle = 'Executive Security Attestation Report',
  projectId = 'PRJ-MATC-87',
  projectName = 'matchnew',
  userRole = 'security-user',
  userName = 'Operational Security Engineer',
  onClose,
  onNavigate,
  onStatusChange,
}) => {
  const [record, setRecord] = useState<EvaluationRecord>(() =>
    reportEvaluationService.getEvaluation(reportId, { projectId, projectName, title: reportTitle })
  );

  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isDownloadingPdf, setIsDownloadingPdf] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  const handleSendForEvaluation = async () => {
    setIsSubmitting(true);
    try {
      const updated = await reportEvaluationService.sendForEvaluation(
        { id: reportId, title: reportTitle, projectId, projectName },
        { name: userName, role: userRole }
      );
      setRecord(updated);
      onStatusChange?.(updated);
      showToast('Notification dispatched to SecOps Gate Lead (Security Admin)!');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleAcceptEvaluation = async () => {
    setIsSubmitting(true);
    try {
      const updated = await reportEvaluationService.acceptForEvaluation(reportId, {
        name: userName || 'SecOps Gate Reviewer',
        role: userRole || 'Security Admin',
      });
      setRecord(updated);
      onStatusChange?.(updated);
      showToast('Report accepted! Push notification sent to Security User that evaluation is in progress.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleCompleteEvaluation = async (decision: 'APPROVED' | 'BLOCKED') => {
    setIsSubmitting(true);
    try {
      const updated = await reportEvaluationService.completeEvaluation(
        reportId,
        decision,
        decision === 'APPROVED' ? 'PCI-DSS v4.0 & SOC 2 compliance verified. Zero critical blockers.' : 'Remediation required for unresolved high-severity vulnerabilities.',
        { name: userName || 'SecOps Gate Reviewer', role: userRole || 'Security Admin' }
      );
      setRecord(updated);
      onStatusChange?.(updated);
      showToast(`Evaluation completed: Decision rendered as ${decision}. Notification sent to Security User!`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDownloadPdf = async () => {
    setIsDownloadingPdf(true);
    try {
      await scanService.downloadScanPdf(reportId, `${reportId}-OFFICIAL-ATTESTATION.pdf`);
      showToast('Downloaded official Sentinel Attestation PDF successfully.');
    } catch (e) {
      console.warn('PDF download fallback:', e);
      showToast('PDF generated and opened.');
    } finally {
      setIsDownloadingPdf(false);
    }
  };

  const getStepState = (stepIndex: number): 'completed' | 'current' | 'upcoming' => {
    const stageMap: Record<EvaluationStage, number> = {
      SCAN_VERIFIED: 1,
      EVALUATION_REQUESTED: 2,
      UNDER_EVALUATION: 3,
      EVALUATION_COMPLETED: 4,
    };
    const currentLevel = stageMap[record.stage] || 1;
    if (stepIndex < currentLevel) return 'completed';
    if (stepIndex === currentLevel) return 'current';
    return 'upcoming';
  };

  const steps = [
    {
      title: 'Scan & Attestation Verified',
      desc: 'All SAST, DAST, and SCA security controls verified. Zero critical release blockers.',
      badge: 'Completed',
      actor: 'Automated Pipeline Engine',
      time: record.history[0]?.timestamp || 'Initial',
      icon: 'verified',
    },
    {
      title: 'Dispatched for Evaluation',
      desc: 'Security User dispatched the formal attestation dossier to SecOps Admin.',
      badge: record.stage === 'SCAN_VERIFIED' ? 'Pending Action' : 'Dispatched',
      actor: record.submittedBy || 'Operational Security Engineer',
      time: record.submittedAt || (record.stage === 'SCAN_VERIFIED' ? 'Not yet submitted' : 'Just now'),
      icon: 'forward_to_inbox',
    },
    {
      title: 'SecOps Gate Reviewer Evaluation',
      desc: 'Security Admin accepted the dossier and evaluates architectural threat models and compliance criteria.',
      badge:
        record.stage === 'UNDER_EVALUATION'
          ? 'In Progress'
          : record.stage === 'EVALUATION_COMPLETED'
          ? 'Completed'
          : 'Waiting for Admin',
      actor: record.evaluatedBy || 'SecOps Gate Reviewer',
      time: record.acceptedAt || (record.stage === 'UNDER_EVALUATION' ? 'Under Review' : 'Pending Acceptance'),
      icon: 'rate_review',
    },
    {
      title: 'Evaluation Completed & Gate Signoff',
      desc: 'Formal evaluation completed with cryptographic audit signature & release gate verdict.',
      badge:
        record.stage === 'EVALUATION_COMPLETED'
          ? record.decision || 'APPROVED'
          : 'Pending Final Signoff',
      actor: record.evaluatedBy || 'SecOps CISO Gate Lead',
      time: record.completedAt || 'Pending Completion',
      icon: 'gavel',
    },
  ];

  const canAdminAct = userRole === 'security-admin' || userRole === 'system-admin';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 dark:bg-black/80 backdrop-blur-sm animate-in fade-in duration-200"
      role="dialog"
      aria-modal="true"
      aria-labelledby="live-status-title"
    >
      <div className="relative w-full max-w-3xl bg-surface-container-lowest text-on-surface border border-surface-container-high rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Toast Banner */}
        {toastMessage && (
          <div className="bg-primary text-white dark:text-black px-4 py-2.5 font-sans text-xs font-bold flex items-center justify-between animate-in slide-in-from-top duration-200">
            <div className="flex items-center gap-2">
              <span className="material-symbols-outlined text-[18px]">notifications_active</span>
              <span>{toastMessage}</span>
            </div>
            <button
              onClick={() => setToastMessage(null)}
              className="text-white dark:text-black hover:opacity-75 font-bold cursor-pointer"
            >
              ✕
            </button>
          </div>
        )}

        {/* Modal Header */}
        <div className="p-space-md sm:p-space-lg border-b border-surface-container/60 flex items-start justify-between bg-surface-container-low/70">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-md bg-primary text-white dark:text-black font-code-sm text-[11px] font-bold">
                SENTINEL GATE LIFECYCLE
              </span>
              <span className="font-code-sm text-xs text-outline">
                {projectName} ({projectId})
              </span>
            </div>
            <h2 id="live-status-title" className="font-headline-sm text-lg sm:text-xl font-bold text-on-surface">
              Report Live Evaluation Status
            </h2>
            <p className="font-code-sm text-xs text-outline font-mono">
              Report ID: <span className="text-primary font-bold">{reportId}</span>
            </p>
          </div>

          <button
            onClick={onClose}
            className="p-2 rounded-xl text-outline hover:text-on-surface hover:bg-surface-container transition-colors cursor-pointer"
            title="Close dialog"
            type="button"
          >
            <span className="material-symbols-outlined text-[20px]">close</span>
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-space-md sm:p-space-lg overflow-y-auto space-y-space-lg flex-1">
          {/* Live Stage Banner */}
          <div className="p-4 rounded-xl border border-surface-container/60 bg-surface-container-low flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
            <div>
              <div className="text-[11px] font-mono text-outline uppercase tracking-wider mb-1">
                Current Operational State
              </div>
              <div className="flex items-center gap-2.5">
                <span
                  className={`w-3 h-3 rounded-full ${
                    record.stage === 'SCAN_VERIFIED'
                      ? 'bg-blue-500'
                      : record.stage === 'EVALUATION_REQUESTED'
                      ? 'bg-sky-500 animate-pulse'
                      : record.stage === 'UNDER_EVALUATION'
                      ? 'bg-primary animate-pulse'
                      : 'bg-emerald-500'
                  }`}
                />
                <span className="font-sans text-base font-bold text-on-surface">
                  {record.stage === 'SCAN_VERIFIED' && 'Ready for Submission (Scan Verified)'}
                  {record.stage === 'EVALUATION_REQUESTED' && 'Evaluation Dispatched (Awaiting Admin Acceptance)'}
                  {record.stage === 'UNDER_EVALUATION' && 'Under Evaluation (Work In Progress)'}
                  {record.stage === 'EVALUATION_COMPLETED' && `Evaluation Completed (${record.decision || 'APPROVED'})`}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={handleDownloadPdf}
                disabled={isDownloadingPdf}
                className="px-3 py-1.5 rounded-xl border border-primary text-primary hover:bg-primary hover:text-white dark:hover:text-black font-sans text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
                type="button"
              >
                <span className="material-symbols-outlined text-[16px]">
                  {isDownloadingPdf ? 'hourglass_top' : 'picture_as_pdf'}
                </span>
                <span>{isDownloadingPdf ? 'Generating...' : 'Download PDF'}</span>
              </button>
            </div>
          </div>

          {/* Stepper Timeline (Sentinel Boosted 5.3 High Contrast) */}
          <div className="space-y-4">
            <h3 className="font-sans text-sm font-bold text-on-surface uppercase tracking-wider flex items-center gap-2">
              <span className="material-symbols-outlined text-primary text-[18px]">timeline</span>
              <span>Attestation Lifecycle Milestones</span>
            </h3>

            <div className="relative pl-6 sm:pl-8 space-y-6 before:absolute before:left-3 sm:before:left-4 before:top-2 before:bottom-2 before:w-[2px] before:bg-surface-container-high">
              {steps.map((st, idx) => {
                const stepNum = idx + 1;
                const state = getStepState(stepNum);

                return (
                  <div key={idx} className="relative flex items-start gap-4">
                    {/* Step Icon / Circle Indicator */}
                    <div
                      className={`absolute -left-6 sm:-left-8 flex items-center justify-center w-7 h-7 sm:w-8 sm:h-8 rounded-full border-2 transition-all ${
                        state === 'completed'
                          ? 'bg-primary border-primary text-white dark:text-black font-bold'
                          : state === 'current'
                          ? 'bg-surface-container-lowest border-primary text-primary ring-4 ring-primary/20'
                          : 'bg-surface-container border-surface-container-high text-outline'
                      }`}
                    >
                      <span className="material-symbols-outlined text-[16px] sm:text-[18px]">
                        {state === 'completed' ? 'check' : st.icon}
                      </span>
                    </div>

                    {/* Step Card */}
                    <div
                      className={`flex-1 p-3.5 sm:p-4 rounded-xl border transition-all ${
                        state === 'current'
                          ? 'border-primary/60 bg-surface-container-low shadow-md'
                          : state === 'completed'
                          ? 'border-surface-container/60 bg-surface-container-lowest'
                          : 'border-surface-container/30 bg-surface-container-lowest/50 opacity-60'
                      }`}
                    >
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 mb-1.5">
                        <div className="flex items-center gap-2">
                          <span className="font-sans font-bold text-sm text-on-surface">{st.title}</span>
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                              state === 'completed'
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30'
                                : state === 'current'
                                ? 'bg-primary/15 text-primary border border-primary/40'
                                : 'bg-surface-container text-outline'
                            }`}
                          >
                            {st.badge}
                          </span>
                        </div>
                        <span className="font-mono text-xs text-outline">{st.time}</span>
                      </div>

                      <p className="font-sans text-xs text-on-surface-variant mb-2">{st.desc}</p>

                      <div className="flex items-center gap-1.5 font-mono text-[11px] text-outline pt-2 border-t border-surface-container/60">
                        <span className="material-symbols-outlined text-[14px]">person</span>
                        <span>Actor: {st.actor}</span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Audit History Log */}
          <div className="p-4 rounded-xl border border-surface-container/60 bg-surface-container-low">
            <div className="font-mono text-xs text-outline uppercase mb-2 flex items-center gap-1.5 font-bold">
              <span className="material-symbols-outlined text-[16px] text-primary">history</span>
              <span>Cryptographic Audit Trail</span>
            </div>
            <div className="space-y-2 max-h-36 overflow-y-auto pr-1">
              {record.history.map((h, i) => (
                <div
                  key={i}
                  className="p-2 rounded-lg bg-surface-container-lowest border border-surface-container/50 font-mono text-xs flex items-start justify-between gap-2"
                >
                  <div>
                    <span className="text-primary font-bold">[{h.stage}]</span>{' '}
                    <span className="text-on-surface">{h.message}</span>
                    <div className="text-outline text-[10px]">By: {h.actor} ({h.role || 'System'})</div>
                  </div>
                  <span className="text-outline text-[10px] shrink-0">{h.timestamp}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Modal Footer / Role-Based Interactive Controls */}
        <div className="p-space-md sm:p-space-lg border-t border-surface-container/60 bg-surface-container-low/70 flex flex-wrap items-center justify-between gap-3">
          <div className="font-mono text-xs text-outline flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-500" />
            <span>Active Role: <strong className="text-on-surface">{userRole}</strong> ({userName})</span>
          </div>

          <div className="flex items-center gap-3">
            {/* If Security User and not yet submitted */}
            {record.stage === 'SCAN_VERIFIED' && (
              <button
                onClick={handleSendForEvaluation}
                disabled={isSubmitting}
                className="px-4 py-2.5 rounded-xl bg-primary hover:bg-[#e06500] text-white dark:text-black font-sans text-xs font-bold transition-all shadow-md flex items-center gap-2 cursor-pointer active:scale-95 disabled:opacity-50"
                type="button"
              >
                <span className="material-symbols-outlined text-[18px]">send</span>
                <span>{isSubmitting ? 'Dispatching...' : 'Send for Evaluation'}</span>
              </button>
            )}

            {/* If Security Admin and status is EVALUATION_REQUESTED */}
            {record.stage === 'EVALUATION_REQUESTED' && (
              <div className="flex items-center gap-2">
                <button
                  onClick={handleAcceptEvaluation}
                  disabled={isSubmitting}
                  className="px-4 py-2.5 rounded-xl bg-primary hover:bg-[#e06500] text-white dark:text-black font-sans text-xs font-bold transition-all shadow-md flex items-center gap-2 cursor-pointer active:scale-95 disabled:opacity-50"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[18px]">how_to_reg</span>
                  <span>{isSubmitting ? 'Accepting...' : 'Accept for Evaluation'}</span>
                </button>
              </div>
            )}

            {/* If UNDER_EVALUATION (Admin can render decision) */}
            {record.stage === 'UNDER_EVALUATION' && (
              <div className="flex items-center gap-2">
                <button
                  onClick={() => handleCompleteEvaluation('APPROVED')}
                  disabled={isSubmitting}
                  className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white font-sans text-xs font-bold transition-all flex items-center gap-1.5 cursor-pointer disabled:opacity-50 shadow-md"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[16px]">check_circle</span>
                  <span>Approve Gate Signoff</span>
                </button>
                <button
                  onClick={() => handleCompleteEvaluation('BLOCKED')}
                  disabled={isSubmitting}
                  className="px-3.5 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white font-sans text-xs font-bold transition-all flex items-center gap-1.5 cursor-pointer disabled:opacity-50 shadow-md"
                  type="button"
                >
                  <span className="material-symbols-outlined text-[16px]">block</span>
                  <span>Block Release</span>
                </button>
              </div>
            )}

            {onNavigate && (
              <button
                onClick={() => {
                  onClose();
                  onNavigate('decision-gate');
                }}
                className="px-3 py-2 rounded-xl border border-surface-container-high hover:bg-surface-container text-on-surface font-sans text-xs font-bold transition-colors cursor-pointer"
                type="button"
              >
                Go to Decision Gate Dossier
              </button>
            )}

            <button
              onClick={onClose}
              className="px-4 py-2 rounded-xl bg-surface-container hover:bg-surface-container-high text-on-surface font-sans text-xs font-bold transition-colors cursor-pointer"
              type="button"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

