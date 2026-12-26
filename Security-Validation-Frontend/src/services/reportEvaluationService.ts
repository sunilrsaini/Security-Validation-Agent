import { notificationWsService } from './notificationWsService';

export type EvaluationStage =
  | 'SCAN_VERIFIED'
  | 'EVALUATION_REQUESTED'
  | 'UNDER_EVALUATION'
  | 'EVALUATION_COMPLETED';

export interface EvaluationHistoryItem {
  stage: EvaluationStage;
  timestamp: string;
  actor: string;
  role?: string;
  message: string;
}

export interface EvaluationRecord {
  reportId: string;
  projectId: string;
  projectName: string;
  reportTitle: string;
  stage: EvaluationStage;
  submittedBy?: string;
  submittedAt?: string;
  evaluatedBy?: string;
  acceptedAt?: string;
  completedAt?: string;
  decision?: 'APPROVED' | 'BLOCKED' | 'CONDITIONAL';
  decisionNotes?: string;
  history: EvaluationHistoryItem[];
}

const STORAGE_KEY = 'sentinel_report_evaluations_v1';
const EVENT_NAME = 'sentinel:report_evaluation_updated';

class ReportEvaluationService {
  private records: Record<string, EvaluationRecord> = {};
  private listeners: Set<(records: Record<string, EvaluationRecord>) => void> = new Set();

  constructor() {
    this.loadFromStorage();
    if (typeof window !== 'undefined') {
      window.addEventListener('storage', (e) => {
        if (e.key === STORAGE_KEY) {
          this.loadFromStorage();
          this.notifyListeners();
        }
      });
      window.addEventListener(EVENT_NAME, () => {
        this.loadFromStorage();
        this.notifyListeners();
      });
    }
  }

  private loadFromStorage(): void {
    if (typeof window === 'undefined') return;
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        this.records = JSON.parse(raw);
      } else {
        // Initialize with default state for seed reports
        this.records = {
          'REP-PRJ-MATC-87-1869': {
            reportId: 'REP-PRJ-MATC-87-1869',
            projectId: 'PRJ-MATC-87',
            projectName: 'matchnew',
            reportTitle: 'matchnew — Verification & Compliance Report (Deep Penetration & Compliance Gate)',
            stage: 'SCAN_VERIFIED',
            history: [
              {
                stage: 'SCAN_VERIFIED',
                timestamp: new Date(Date.now() - 3600000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
                actor: 'Automated Pipeline (Scanner Engine)',
                role: 'Security Engine',
                message: 'All automated scan controls executed and verified. Gate attestation dossier compiled.',
              },
            ],
          },
        };
        this.saveToStorage();
      }
    } catch (err) {
      console.warn('[ReportEvaluationService] Failed to load from storage:', err);
      this.records = {};
    }
  }

  private saveToStorage(): void {
    if (typeof window === 'undefined') return;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(this.records));
      window.dispatchEvent(new CustomEvent(EVENT_NAME, { detail: this.records }));
    } catch (err) {
      console.warn('[ReportEvaluationService] Failed to save to storage:', err);
    }
  }

  private notifyListeners(): void {
    this.listeners.forEach((listener) => {
      try {
        listener({ ...this.records });
      } catch (e) {
        console.error('[ReportEvaluationService] Listener error:', e);
      }
    });
  }

  public subscribe(listener: (records: Record<string, EvaluationRecord>) => void): () => void {
    this.listeners.add(listener);
    listener({ ...this.records });
    return () => {
      this.listeners.delete(listener);
    };
  }

  public getEvaluation(reportId: string, fallback?: { projectId?: string; projectName?: string; title?: string }): EvaluationRecord {
    if (this.records[reportId]) {
      return this.records[reportId];
    }

    // Create initial verified state if missing
    const newRecord: EvaluationRecord = {
      reportId,
      projectId: fallback?.projectId || 'UNKNOWN',
      projectName: fallback?.projectName || 'Target Project',
      reportTitle: fallback?.title || reportId,
      stage: 'SCAN_VERIFIED',
      history: [
        {
          stage: 'SCAN_VERIFIED',
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          actor: 'Automated Pipeline Engine',
          role: 'Security Engine',
          message: 'Scan controls completed & attestation ready for dispatch.',
        },
      ],
    };

    this.records[reportId] = newRecord;
    this.saveToStorage();
    return newRecord;
  }

  public getAllEvaluations(): Record<string, EvaluationRecord> {
    return { ...this.records };
  }

  /**
   * Action 1: Security User sends report for evaluation to Security Admin.
   */
  public async sendForEvaluation(
    report: { id: string; title: string; projectId?: string; projectName?: string },
    actor: { name: string; role?: string }
  ): Promise<EvaluationRecord> {
    const existing = this.getEvaluation(report.id, {
      projectId: report.projectId,
      projectName: report.projectName,
      title: report.title,
    });

    const nowStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    const updated: EvaluationRecord = {
      ...existing,
      reportTitle: report.title || existing.reportTitle,
      stage: 'EVALUATION_REQUESTED',
      submittedBy: actor.name,
      submittedAt: nowStr,
      history: [
        ...existing.history,
        {
          stage: 'EVALUATION_REQUESTED',
          timestamp: nowStr,
          actor: actor.name,
          role: actor.role || 'Operational Security Engineer',
          message: `Submitted report ${report.id} to Security Admin for Gate Evaluation.`,
        },
      ],
    };

    this.records[report.id] = updated;
    this.saveToStorage();
    this.notifyListeners();

    // Push real-time notification to Security Admin
    await notificationWsService.pushNotification({
      id: `eval-req-${report.id}-${Date.now()}`,
      title: `Gate Evaluation Requested: ${report.id} (${report.projectName || 'Project'})`,
      time: 'Just now',
      level: 'warning',
      target: 'Security Admin',
      unread: true,
      category: 'GATE_EVALUATION',
    });

    return updated;
  }

  /**
   * Action 2: Security Admin accepts report for evaluation.
   */
  public async acceptForEvaluation(
    reportId: string,
    adminActor: { name: string; role?: string }
  ): Promise<EvaluationRecord> {
    const existing = this.getEvaluation(reportId);
    const nowStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    const updated: EvaluationRecord = {
      ...existing,
      stage: 'UNDER_EVALUATION',
      evaluatedBy: adminActor.name,
      acceptedAt: nowStr,
      history: [
        ...existing.history,
        {
          stage: 'UNDER_EVALUATION',
          timestamp: nowStr,
          actor: adminActor.name,
          role: adminActor.role || 'SecOps Gate Lead',
          message: `Evaluation accepted by ${adminActor.name}. Review in progress.`,
        },
      ],
    };

    this.records[reportId] = updated;
    this.saveToStorage();
    this.notifyListeners();

    // Push real-time notification to Security User that evaluation was accepted
    await notificationWsService.pushNotification({
      id: `eval-acc-${reportId}-${Date.now()}`,
      title: `Evaluation In Progress: ${reportId} accepted by ${adminActor.name}`,
      time: 'Just now',
      level: 'info',
      target: 'Security User',
      unread: true,
      category: 'GATE_EVALUATION',
    });

    return updated;
  }

  /**
   * Action 3: Security Admin renders final gate decision / completes evaluation.
   */
  public async completeEvaluation(
    reportId: string,
    decision: 'APPROVED' | 'BLOCKED' | 'CONDITIONAL',
    notes: string,
    adminActor: { name: string; role?: string }
  ): Promise<EvaluationRecord> {
    const existing = this.getEvaluation(reportId);
    const nowStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    const updated: EvaluationRecord = {
      ...existing,
      stage: 'EVALUATION_COMPLETED',
      completedAt: nowStr,
      decision,
      decisionNotes: notes,
      history: [
        ...existing.history,
        {
          stage: 'EVALUATION_COMPLETED',
          timestamp: nowStr,
          actor: adminActor.name,
          role: adminActor.role || 'SecOps Gate Lead',
          message: `Evaluation completed with decision: ${decision}. ${notes}`,
        },
      ],
    };

    this.records[reportId] = updated;
    this.saveToStorage();
    this.notifyListeners();

    // Push real-time notification to Security User & System
    await notificationWsService.pushNotification({
      id: `eval-comp-${reportId}-${Date.now()}`,
      title: `Gate Evaluation Completed: ${reportId} [${decision}]`,
      time: 'Just now',
      level: decision === 'APPROVED' ? 'info' : 'critical',
      target: 'Security User & Project Lead',
      unread: true,
      category: 'GATE_EVALUATION',
    });

    return updated;
  }
}

export const reportEvaluationService = new ReportEvaluationService();

