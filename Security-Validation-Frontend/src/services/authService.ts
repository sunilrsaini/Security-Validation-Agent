import { apiFetch } from './api';
import { SystemUser } from '../types';

export interface LoginResponse {
  access_token: string;
  token_type: string;
  user?: SystemUser;
}

export const authService = {
  /**
   * Authenticate against FastAPI backend (/api/v1/auth/login/json)
   */
  async login(username: string, password: string): Promise<LoginResponse> {
    const data = await apiFetch<LoginResponse>('/auth/login/json', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });

    if (data.access_token) {
      try {
        localStorage.setItem('sentinel_access_token', data.access_token);
      } catch (e) {
        console.error('Failed to persist token', e);
      }
    }
    return data;
  },

  /**
   * Retrieve current authenticated user profile (/api/v1/auth/me)
   */
  async getMe(): Promise<SystemUser> {
    return apiFetch<SystemUser>('/auth/me', { method: 'GET' });
  },

  /**
   * Destroy session on backend and clear all local storage / session credentials
   */
  async logout(reason = 'user_logout'): Promise<void> {
    try {
      await apiFetch('/auth/logout', {
        method: 'POST',
        body: JSON.stringify({ reason }),
      }, 2000);
    } catch (e) {
      // Backend logout attempt logged or network unreachable; proceed with local teardown
      console.warn('Backend session destruction notice:', e);
    } finally {
      try {
        localStorage.removeItem('sentinel_access_token');
        localStorage.setItem('sentinel_is_authenticated', 'false');
        localStorage.removeItem('sentinel_authed_user_id');
        localStorage.removeItem('sentinel_idle_last_active');
        sessionStorage.clear();
      } catch (e) {
        console.error('Failed to clear session storage:', e);
      }
    }
  },

  /**
   * Provision a new user identity (/api/v1/users/)
   */
  async provisionUser(payload: {
    username: string;
    password: string;
    name: string;
    email: string;
    role?: string;
    roleTitle?: string;
    department?: string;
  }): Promise<SystemUser> {
    return apiFetch<SystemUser>('/users/', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
};

