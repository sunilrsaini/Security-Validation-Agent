import { apiFetch } from './api';
import { SecurityChecklist } from '../types';

export const checklistService = {
  /**
   * Fetch all security checklists from the backend database (/api/v1/compliance/checklists).
   * Supports filtering by agentName, moduleId, and projectName.
   * Checklists are 100% database-driven without hardcoded values.
   */
  async listChecklists(agentName?: string, moduleId?: string, projectName?: string): Promise<SecurityChecklist[]> {
    try {
      const params = new URLSearchParams();
      if (agentName && agentName !== 'ALL') {
        params.append('agent_name', agentName);
      }
      if (moduleId && moduleId !== 'ALL') {
        params.append('module_id', moduleId);
      }
      if (projectName && projectName !== 'ALL') {
        params.append('project_name', projectName);
      }
      const queryString = params.toString() ? `?${params.toString()}` : '';
      const data = await apiFetch<SecurityChecklist[]>(`/compliance/checklists${queryString}`);
      if (Array.isArray(data)) {
        return data;
      }
      return [];
    } catch (err) {
      console.error('Failed to fetch security checklists from database:', err);
      return [];
    }
  },

  /**
   * Fetch a single checklist by ID or code directly from the database.
   */
  async getChecklist(id: string): Promise<SecurityChecklist | null> {
    try {
      return await apiFetch<SecurityChecklist>(`/compliance/checklists/${encodeURIComponent(id)}`);
    } catch (err) {
      console.error(`Failed to fetch checklist ${id} from database:`, err);
      return null;
    }
  },

  /**
   * Persist a new security checklist to the PostgreSQL database.
   */
  async createChecklist(checklist: Partial<SecurityChecklist>): Promise<SecurityChecklist> {
    const payload = {
      code: checklist.code || `CHK-CUST-${Date.now().toString().slice(-4)}`,
      title: checklist.title || 'Untitled Checklist',
      agent_name: checklist.agentName || checklist.agent_name || 'sast_agent',
      project_name: checklist.projectName || checklist.project_name || 'All Projects',
      project_id: checklist.projectId || checklist.project_id || '',
      category: checklist.category || 'General Security',
      module_id: checklist.moduleId || 'MOD-SAST',
      module_name: checklist.moduleName || 'Static Application Security Testing (SAST)',
      severity: checklist.severity || 'HIGH',
      enforcement: checklist.enforcement || 'BLOCKING',
      compliance_framework: checklist.complianceFramework || 'OWASP Top 10:2025',
      standard_ref: checklist.standardRef || '',
      description: checklist.description || '',
      purpose: checklist.purpose || '',
      risk_addressed: checklist.riskAddressed || '',
      required_evidence: checklist.requiredEvidence || '',
      default_selected: checklist.defaultSelected ?? true,
      selected: checklist.selected ?? true,
      owner_policy_source: checklist.ownerPolicySource || '',
      status: checklist.status || 'ACTIVE',
      sla_days: checklist.slaDays || 1,
      author: checklist.author || 'Sentinel SecOps',
      version: checklist.version || 'v1.0.0',
      applicable_scope: checklist.applicableScope || '',
      applicable_project_type_ids: checklist.applicableProjectTypeIds || [],
      controls: checklist.controls || [],
      items: checklist.controls || [],
    };
    return await apiFetch<SecurityChecklist>('/compliance/checklists', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  /**
   * Delete a checklist from the database.
   */
  async deleteChecklist(id: string): Promise<boolean> {
    try {
      await apiFetch<{ status: string }>(`/compliance/checklists/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      return true;
    } catch (err) {
      console.error(`Failed to delete checklist ${id} from database:`, err);
      return false;
    }
  },

  /**
   * Fetch all security modules from the backend database.
   */
  async listModules(): Promise<any[]> {
    try {
      const data = await apiFetch<any[]>('/compliance/catalog/modules');
      return Array.isArray(data) ? data : [];
    } catch (err) {
      console.warn('Failed to load modules from database:', err);
      return [];
    }
  },

  /**
   * Fetch all project types from the backend database.
   */
  async listProjectTypes(domain?: string): Promise<any[]> {
    try {
      const q = domain && domain !== 'ALL' ? `?domain=${encodeURIComponent(domain)}` : '';
      const data = await apiFetch<any[]>(`/compliance/project-types${q}`);
      return Array.isArray(data) ? data : [];
    } catch (err) {
      console.warn('Failed to load project types from database:', err);
      return [];
    }
  },
};

