import { apiFetch } from './api';
import { ProjectGateDossier } from '../types';

export const decisionGateService = {
  async getAllDecisionGateDossiers(): Promise<Record<string, ProjectGateDossier>> {
    return apiFetch<Record<string, ProjectGateDossier>>('/orchestration/decision-gate');
  },

  async getDecisionGateDossier(projectId: string): Promise<ProjectGateDossier> {
    return apiFetch<ProjectGateDossier>(`/orchestration/decision-gate/${projectId}`);
  },

  async submitGateDecision(
    projectId: string,
    payload: {
      decision: 'approve' | 'exception' | 'request_changes' | 'reject';
      justification: string;
      riskExpiration?: string;
      autoBroadcast?: boolean;
      actorName?: string;
      actorRole?: string;
      reportId?: string;
    }
  ): Promise<ProjectGateDossier> {
    return apiFetch<ProjectGateDossier>(`/orchestration/decision-gate/${projectId}/decision`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
};
