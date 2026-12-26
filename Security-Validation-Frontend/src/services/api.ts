/**
 * Sentinel Security Platform - Centralized API Client
 * Connects frontend to the FastAPI Backend (/api/v1)
 */

export const API_BASE_URL = __API_BASE_URL__;
export const API_WEBSOCKET_BASE_URL = API_BASE_URL.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:');

export interface ApiError extends Error {
  status?: number;
  detail?: string;
}

export async function apiFetch<T>(
  endpoint: string,
  options: RequestInit = {},
  timeoutMs = 4000
): Promise<T> {
  const url = `${API_BASE_URL}${endpoint.startsWith('/') ? endpoint : `/${endpoint}`}`;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };

  const token = localStorage.getItem('sentinel_access_token');
  if (token && !headers['Authorization']) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...options,
      headers,
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      let errorDetail = `HTTP ${response.status} ${response.statusText}`;
      try {
        const errorJson = await response.json();
        if (errorJson.detail) {
          errorDetail = typeof errorJson.detail === 'string' ? errorJson.detail : JSON.stringify(errorJson.detail);
        }
      } catch {
        // Response body wasn't JSON
      }

      if (response.status === 401 && !endpoint.includes('/auth/login')) {
        try {
          localStorage.removeItem('sentinel_access_token');
          localStorage.removeItem('sentinel_authed_user_id');
          localStorage.setItem('sentinel_is_authenticated', 'false');
          window.dispatchEvent(new CustomEvent('sentinel_session_expired'));
        } catch {
          // Ignore storage errors
        }
      }

      const error: ApiError = new Error(errorDetail);
      error.status = response.status;
      error.detail = errorDetail;
      throw error;
    }

    // Parse JSON if response has content
    const text = await response.text();
    return text ? (JSON.parse(text) as T) : ({} as T);
  } catch (err: any) {
    clearTimeout(timeoutId);
    if (err.name === 'AbortError') {
      const timeoutError: ApiError = new Error('Backend request timed out (service unreachable).');
      timeoutError.status = 504;
      throw timeoutError;
    }
    throw err;
  }
}

/**
 * Check if the FastAPI backend service is online
 */
export async function checkBackendHealth(): Promise<boolean> {
  try {
    const rootUrl = API_BASE_URL.replace(/\/api\/v1\/?$/, '');
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2000);
    const res = await fetch(`${rootUrl}/health`, { signal: controller.signal });
    clearTimeout(timeout);
    return res.ok;
  } catch {
    return false;
  }
}
