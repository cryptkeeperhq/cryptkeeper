const API_BASE = '/api';

export function getToken(): string | null {
  return localStorage.getItem('ck_token');
}

export function setAuthSession(token: string, username: string) {
  localStorage.setItem('ck_token', token);
  localStorage.setItem('ck_username', username);
}

export function clearAuthSession() {
  localStorage.removeItem('ck_token');
  localStorage.removeItem('ck_username');
}

export function getUsername(): string {
  return localStorage.getItem('ck_username') || 'admin';
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (res.status === 401 && path !== '/auth/user') {
    clearAuthSession();
    window.dispatchEvent(new Event('ck:unauthorized'));
    throw new Error('Session expired — please sign in again.');
  }

  const text = await res.text();
  if (!res.ok) {
    throw new Error(text || `${res.status} ${res.statusText}`);
  }

  if (!text) return {} as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    return text as unknown as T;
  }
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, body),
  del: <T>(path: string) => request<T>('DELETE', path),
};
