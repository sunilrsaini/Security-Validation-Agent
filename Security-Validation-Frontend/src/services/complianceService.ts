import { apiFetch } from './api';

export interface ComplianceControlCheck {
  id: string;
  framework: 'PCI-DSS v4.0' | 'SOC 2 Type II' | 'ISO 27001' | 'NIST SP 800-53' | 'CIS v8.0';
  domain: string;
  requirement: string;
  scannerBinding: string;
  method: 'AUTOMATED' | 'HYBRID' | 'MANUAL';
  projectId: string;
  projectName: string;
  status: 'COMPLIANT' | 'COMPENSATING_CONTROL' | 'GAP_IDENTIFIED' | 'IN_REVIEW';
  evidenceTelemetry: string;
  lastEvaluated: string;
  remediationAction?: string;
}

export const complianceService = {
  async getComplianceControls(params?: {
    projectId?: string;
    framework?: string;
    status?: string;
  }): Promise<ComplianceControlCheck[]> {
    const query = new URLSearchParams();
    if (params?.projectId && params.projectId !== 'ALL') query.append('project_id', params.projectId);
    if (params?.framework && params.framework !== 'ALL') query.append('framework', params.framework);
    if (params?.status && params.status !== 'ALL') query.append('status', params.status);

    const queryString = query.toString() ? `?${query.toString()}` : '';
    const data = await apiFetch<any[]>(`/compliance/controls${queryString}`);
    return data.map((item) => ({
      id: item.id,
      framework: item.framework,
      domain: item.domain,
      requirement: item.requirement,
      scannerBinding: item.scannerBinding || item.scanner_binding || '',
      method: item.method || 'AUTOMATED',
      projectId: item.projectId || item.project_id || '',
      projectName: item.projectName || item.project_name || '',
      status: item.status || 'COMPLIANT',
      evidenceTelemetry: item.evidenceTelemetry || item.evidence_telemetry || '',
      lastEvaluated: item.lastEvaluated || item.last_evaluated || 'Just now',
      remediationAction: item.remediationAction || item.remediation_action,
    }));
  },

  async updateComplianceControl(
    controlId: string,
    updateData: Partial<ComplianceControlCheck>
  ): Promise<ComplianceControlCheck> {
    return apiFetch<ComplianceControlCheck>(`/compliance/controls/${controlId}`, {
      method: 'PUT',
      body: JSON.stringify(updateData),
    });
  },

  async syncComplianceControls(): Promise<{ status: string; controls_seeded: number }> {
    return apiFetch<{ status: string; controls_seeded: number }>('/compliance/controls/sync', {
      method: 'POST',
    });
  },

  /**
   * Fetch all security validation engines with their scan methodologies,
   * evaluation criteria, live web threat intel, and prompts.
   */
  async getSecurityEngines(): Promise<any[]> {
    try {
      return await apiFetch<any[]>('/compliance/catalog/modules', { method: 'GET' });
    } catch {
      return [];
    }
  },
};

