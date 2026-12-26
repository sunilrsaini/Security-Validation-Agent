import { apiFetch } from './api';
import { SystemUser, RbacCapability } from '../types';

export interface UserMetrics {
  totalIdentities: number;
  activeCount: number;
  mfaEnforcementPct: number;
  serviceAccountCount: number;
}

export interface ProvisionUserPayload {
  id?: string;
  username: string;
  name: string;
  email: string;
  password: string;
  role: string;
  roleTitle?: string;
  department?: string;
}

export const userService = {
  /**
   * List all identities/users from the backend directory with optional filtering
   */
  async listUsers(params?: { search?: string; role?: string; status?: string }): Promise<SystemUser[]> {
    const query = new URLSearchParams();
    if (params?.search) query.append('search', params.search);
    if (params?.role && params.role !== 'ALL') query.append('role', params.role);
    if (params?.status && params.status !== 'ALL') query.append('status', params.status);

    const qs = query.toString();
    const endpoint = `/users/${qs ? `?${qs}` : ''}`;
    return apiFetch<SystemUser[]>(endpoint, { method: 'GET' });
  },

  /**
   * Provision a new user or automated service account
   */
  async provisionUser(payload: ProvisionUserPayload): Promise<SystemUser> {
    return apiFetch<SystemUser>('/users/', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  /**
   * Fetch directory aggregate metrics
   */
  async getMetrics(): Promise<UserMetrics> {
    return apiFetch<UserMetrics>('/users/metrics', { method: 'GET' });
  },

  /**
   * Toggle user account status between ACTIVE and SUSPENDED
   */
  async toggleUserStatus(userId: string): Promise<SystemUser> {
    return apiFetch<SystemUser>(`/users/${encodeURIComponent(userId)}/toggle-status`, {
      method: 'POST',
    });
  },

  /**
   * Set user account status explicitly
   */
  async updateUserStatus(userId: string, status: 'ACTIVE' | 'SUSPENDED' | 'PROVISIONING'): Promise<SystemUser> {
    return apiFetch<SystemUser>(`/users/${encodeURIComponent(userId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
  },

  /**
   * Reset / update user password
   */
  async resetPassword(userId: string, newPassword: string): Promise<{ message: string }> {
    return apiFetch<{ message: string }>(`/users/${encodeURIComponent(userId)}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({ newPassword }),
    });
  },

  /**
   * Generate a scoped API token
   */
  async generateApiToken(userId: string): Promise<{ userId: string; apiTokensCount: number; token: string; message: string }> {
    return apiFetch(`/users/${encodeURIComponent(userId)}/generate-token`, {
      method: 'POST',
    });
  },

  /**
   * Dispatch an MFA challenge reset to user email
   */
  async resetMfa(userId: string): Promise<{ userId: string; email: string; status: string; message: string }> {
    return apiFetch(`/users/${encodeURIComponent(userId)}/reset-mfa`, {
      method: 'POST',
    });
  },

  /**
   * Seed standard 7 identities if backend DB is unpopulated
   */
  async seedUsers(): Promise<{ message: string; seededCount: number }> {
    return apiFetch('/users/seed', { method: 'POST' });
  },

  /**
   * Retrieve RBAC capability permissions matrix from backend
   */
  async getRbacMatrix(): Promise<RbacCapability[]> {
    return apiFetch<RbacCapability[]>('/users/rbac-matrix', { method: 'GET' });
  },
};
