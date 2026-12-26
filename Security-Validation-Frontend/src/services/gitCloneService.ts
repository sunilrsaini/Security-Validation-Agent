import { apiFetch } from './api';

export interface GitClonePayload {
  repo_url: string;
  branch: string;
  target_dir?: string;
  depth?: number;
  token?: string;
  clean_existing?: boolean;
}

export interface ProjectClonePayload {
  branch_override?: string;
  depth?: number;
  token?: string;
  clean_existing?: boolean;
}

export interface GitCloneResponse {
  success: boolean;
  project_id?: string;
  repo_url: string;
  branch: string;
  clone_path: string;
  commit_hash?: string;
  commit_message?: string;
  commit_author?: string;
  commit_date?: string;
  total_files?: number;
  duration_seconds?: number;
  message: string;
  error?: string;
}

export interface GitValidatePayload {
  repo_url: string;
  branch?: string;
  token?: string;
}

export interface GitValidateResponse {
  valid: boolean;
  accessible: boolean;
  branch_exists: boolean;
  branches: string[];
  message: string;
  error?: string;
}

/**
 * Dedicated Git Clone Service for Sentinel Security Validation.
 * Use this service to clone projects from specific branches, validate GitLab
 * repository accessibility, inspect remote branches, and manage cloned workspaces.
 */
export const gitCloneService = {
  /**
   * Clone any Git / GitLab repository from a specific branch.
   */
  async cloneRepository(payload: GitClonePayload): Promise<GitCloneResponse> {
    return apiFetch<GitCloneResponse>('/git/clone', {
      method: 'POST',
      body: JSON.stringify(payload),
    }, 180000); // 3-minute timeout for cloning
  },

  /**
   * Clone an onboarded project by its project ID using its saved gitlab_url and default_branch
   * (or an optional branch_override).
   */
  async cloneProject(
    projectId: string,
    payload?: ProjectClonePayload
  ): Promise<GitCloneResponse> {
    return apiFetch<GitCloneResponse>(
      `/projects/${encodeURIComponent(projectId)}/clone`,
      {
        method: 'POST',
        body: JSON.stringify(payload || {}),
      },
      180000
    );
  },

  /**
   * Validate if a Git/GitLab repository is reachable and whether the given branch exists.
   */
  async validateRepository(payload: GitValidatePayload): Promise<GitValidateResponse> {
    return apiFetch<GitValidateResponse>('/git/validate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }, 30000);
  },

  /**
   * List remote branches available for a repository URL.
   */
  async listRemoteBranches(repoUrl: string, token?: string): Promise<string[]> {
    const params = new URLSearchParams({ repo_url: repoUrl });
    if (token) params.set('token', token);
    return apiFetch<string[]>(`/git/branches?${params.toString()}`, {
      method: 'GET',
    }, 30000);
  },

  /**
   * Safely delete a cloned repository directory from the workspace.
   */
  async cleanupRepository(targetDir: string): Promise<{ status: string; cleaned: boolean }> {
    const params = new URLSearchParams({ target_dir: targetDir });
    return apiFetch<{ status: string; cleaned: boolean }>(`/git/cleanup?${params.toString()}`, {
      method: 'DELETE',
    });
  },
};
