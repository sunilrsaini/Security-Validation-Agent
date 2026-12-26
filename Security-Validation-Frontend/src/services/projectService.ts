import { apiFetch } from './api';
import { MonitoredProject } from '../types';

export interface ProjectCreatePayload {
  id?: string;
  name: string;
  gitlab_url: string;
  default_branch?: string;
  project_type: string;
  owner: string;
  security_owner: string;
  description?: string;
  data_classification: string;
  environment: string;
  review_frequency: string;
  approval_group: string;
  criticality_tier: string;
  governance_tags?: string[];
  automated_validation_engines?: {
    sast?: boolean;
    dast?: boolean;
    sca?: boolean;
    secrets?: boolean;
    iac?: boolean;
  };
  // Compatibility fields accepted by backend model_validator
  tags?: string[];
  leadArchitect?: {
    name: string;
    initials: string;
    avatarColor: string;
  };
  armed_engines?: {
    sast?: boolean;
    dast?: boolean;
    sca?: boolean;
    secrets?: boolean;
    iac?: boolean;
  };
  complianceScore?: number;
  healthState?: 'PASSED' | 'CRITICAL' | 'DEGRADED';
}

/**
 * Normalizes backend ProjectResponse (or raw database representation)
 * into a fully populated frontend MonitoredProject object.
 */
export function mapToMonitoredProject(apiProject: any): MonitoredProject {
  const ownerName =
    apiProject.owner ||
    apiProject.lead_architect ||
    (apiProject.leadArchitect && typeof apiProject.leadArchitect === 'object'
      ? apiProject.leadArchitect.name
      : 'SecOps Owner');

  const nameParts = (ownerName || '').trim().split(/\s+/);
  const initials =
    nameParts.length >= 2
      ? `${nameParts[0][0]}${nameParts[1][0]}`.toUpperCase()
      : (ownerName.slice(0, 2) || 'SE').toUpperCase();

  const isTier0 =
    (apiProject.criticality_tier || '').toLowerCase().includes('0') ||
    (apiProject.criticality_tier || '').toLowerCase().includes('crit');
  const isTier1 =
    (apiProject.criticality_tier || '').toLowerCase().includes('1') ||
    (apiProject.criticality_tier || '').toLowerCase().includes('high');

  const defaultAvatarColor = isTier0
    ? 'bg-primary/20 text-primary'
    : isTier1
    ? 'bg-secondary/20 text-secondary'
    : 'bg-surface-container-high text-on-surface';

  const leadArchitect =
    apiProject.leadArchitect && typeof apiProject.leadArchitect === 'object'
      ? {
          name: apiProject.leadArchitect.name || ownerName,
          initials: apiProject.leadArchitect.initials || initials,
          avatarColor: apiProject.leadArchitect.avatarColor || defaultAvatarColor,
        }
      : {
          name: ownerName,
          initials,
          avatarColor: defaultAvatarColor,
        };

  // Determine health state
  let healthState: 'PASSED' | 'CRITICAL' | 'DEGRADED' = 'PASSED';
  if (apiProject.healthState === 'CRITICAL' || apiProject.healthState === 'DEGRADED' || apiProject.healthState === 'PASSED') {
    healthState = apiProject.healthState;
  } else if ((apiProject.critical_high_count || 0) > 0) {
    healthState = 'CRITICAL';
  } else if ((apiProject.open_findings_count || 0) > 0) {
    healthState = 'DEGRADED';
  }

  // Determine vulnerability vector
  const criticalHigh = apiProject.critical_high_count || 0;
  const openCount = apiProject.open_findings_count || 0;
  const vulnVector =
    apiProject.vulnVector && typeof apiProject.vulnVector === 'object'
      ? {
          critical: Number(apiProject.vulnVector.critical ?? Math.floor(criticalHigh / 2)),
          high: Number(apiProject.vulnVector.high ?? Math.ceil(criticalHigh / 2)),
          medium: Number(apiProject.vulnVector.medium ?? Math.max(0, openCount - criticalHigh)),
          low: Number(apiProject.vulnVector.low ?? (openCount > 0 ? 2 : 0)),
        }
      : {
          critical: Math.floor(criticalHigh / 2),
          high: Math.ceil(criticalHigh / 2),
          medium: Math.max(0, openCount - criticalHigh),
          low: openCount > 0 ? 2 : 0,
        };

  // Compliance score
  let complianceScore = 85;
  if (typeof apiProject.complianceScore === 'number') {
    complianceScore = Math.round(apiProject.complianceScore);
  } else if (typeof apiProject.risk_score === 'number') {
    complianceScore = Math.max(0, 100 - apiProject.risk_score);
  }

  // Report status
  let reportStatus: 'Pending Review' | 'Approved' | 'Staged' = 'Staged';
  if (apiProject.reportStatus === 'Pending Review' || apiProject.reportStatus === 'Approved' || apiProject.reportStatus === 'Staged') {
    reportStatus = apiProject.reportStatus;
  } else if (apiProject.scan_status === 'completed') {
    reportStatus = 'Approved';
  } else if (apiProject.scan_status === 'running') {
    reportStatus = 'Pending Review';
  }

  // Tags
  const tags: string[] = Array.isArray(apiProject.governance_tags)
    ? apiProject.governance_tags
    : Array.isArray(apiProject.tags)
    ? apiProject.tags
    : ['tier-1'];

  // Validation Engines
  const engines =
    apiProject.automated_validation_engines ||
    apiProject.automated_engines ||
    apiProject.armed_engines ||
    {};

  const automated_engines = {
    sast: Boolean(engines.sast ?? true),
    dast: Boolean(engines.dast ?? false),
    sca: Boolean(engines.sca ?? true),
    secrets: Boolean(engines.secrets ?? true),
    iac: Boolean(engines.iac ?? false),
  };

  // Scan reference
  const latestScanRef =
    apiProject.latestScanRef ||
    (apiProject.last_scan_at ? `SCAN-${apiProject.id.slice(0, 8)}` : 'SCAN-NEW');

  // Timestamps
  const createdAt = apiProject.created_at || new Date().toISOString();
  const updatedAt = apiProject.updated_at || createdAt;

  return {
    id: apiProject.id,
    name: apiProject.name,
    gitlab_url: apiProject.gitlab_url || apiProject.repo_url || '',
    default_branch: apiProject.default_branch || 'main',
    domain: apiProject.domain || '',
    project_type: apiProject.project_type || 'Cloud-Native Microservices',
    leadArchitect,
    lead_architect: ownerName,
    security_owner: apiProject.security_owner || ownerName,
    description: apiProject.description || '',
    data_classification: apiProject.data_classification || 'Internal',
    environment: apiProject.environment || 'Production',
    review_frequency: apiProject.review_frequency || 'Continuous',
    approval_group: apiProject.approval_group || 'SecOps',
    criticality_tier: apiProject.criticality_tier || 'Tier-1',
    tags,
    automated_engines,
    baseline_compliance_sla_target: apiProject.baseline_compliance_sla_target || complianceScore,
    created_at: createdAt,
    updated_at: updatedAt,
    healthState,
    latestScanRef,
    vulnVector,
    complianceScore,
    reportStatus,
    lastRun: apiProject.lastRun || 'Just now',
  };
}

export const projectService = {
  /**
   * Fetch all onboarded projects from backend fleet registry (/projects/)
   */
  async listProjects(): Promise<MonitoredProject[]> {
    const rawProjects = await apiFetch<any[]>('/projects/', { method: 'GET' });
    return (rawProjects || []).map(mapToMonitoredProject);
  },

  /**
   * Retrieve a single project target by ID (/projects/{project_id})
   */
  async getProject(projectId: string): Promise<MonitoredProject> {
    const raw = await apiFetch<any>(`/projects/${encodeURIComponent(projectId)}`, {
      method: 'GET',
    });
    return mapToMonitoredProject(raw);
  },

  /**
   * Onboard / create a new project in the FastAPI backend (/projects/)
   */
  async createProject(payload: ProjectCreatePayload): Promise<MonitoredProject> {
    const raw = await apiFetch<any>('/projects/', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    return mapToMonitoredProject(raw);
  },

  /**
   * Update an existing project (/projects/{project_id})
   */
  async updateProject(
    projectId: string,
    payload: Partial<ProjectCreatePayload>
  ): Promise<MonitoredProject> {
    const raw = await apiFetch<any>(`/projects/${encodeURIComponent(projectId)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
    return mapToMonitoredProject(raw);
  },

  /**
   * Delete a project from the fleet registry (/projects/{project_id})
   */
  async deleteProject(projectId: string): Promise<{ status: string; message: string }> {
    return apiFetch<{ status: string; message: string }>(
      `/projects/${encodeURIComponent(projectId)}`,
      { method: 'DELETE' }
    );
  },



  /**
   * Fetch the 9 official industry domains from backend project_catalog (/projects/catalog/domains)
   */
  async getCatalogDomains(): Promise<string[]> {
    try {
      const res = await apiFetch<{ domains: string[] }>('/projects/catalog/domains', {
        method: 'GET',
      });
      return res?.domains || [];
    } catch {
      return [];
    }
  },

  /**
   * Fetch standard catalog projects optionally filtered by domain (/projects/catalog)
   */
  async getProjectCatalog(domain?: string): Promise<any[]> {
    try {
      const url = domain
        ? `/projects/catalog?domain=${encodeURIComponent(domain)}`
        : '/projects/catalog';
      return await apiFetch<any[]>(url, { method: 'GET' });
    } catch {
      return [];
    }
  },

  /**
   * Fetch distinct project categories from backend project_catalog (/projects/catalog/categories)
   */
  async getCatalogCategories(): Promise<string[]> {
    try {
      const res = await apiFetch<{ categories: string[] }>('/projects/catalog/categories', {
        method: 'GET',
      });
      return res?.categories || [];
    } catch {
      return [];
    }
  },
};


