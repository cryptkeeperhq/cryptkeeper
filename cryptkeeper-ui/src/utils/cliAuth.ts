const CLI_AUTH_STORAGE_KEY = 'ck_cli_auth_pending';

export interface PendingCLIAuth {
  callback: string;
  state: string;
}

// Only permit loopback localhost callbacks to prevent open-redirect JWT theft.
export function isValidCLICallback(raw: string): boolean {
  try {
    const u = new URL(raw);
    return (
      u.protocol === 'http:' &&
      (u.hostname === '127.0.0.1' || u.hostname === 'localhost') &&
      u.pathname === '/callback' &&
      u.port !== ''
    );
  } catch {
    return false;
  }
}

export function extractCLIAuthFromLocation(): PendingCLIAuth | null {
  const sources = [window.location.search];
  const hash = window.location.hash;
  const qIdx = hash.indexOf('?');
  if (qIdx !== -1) {
    sources.push(hash.slice(qIdx));
  }
  for (const qs of sources) {
    if (!qs) continue;
    const params = new URLSearchParams(qs);
    const cb = params.get('cli_callback');
    const st = params.get('cli_state');
    if (cb && st && isValidCLICallback(cb)) {
      return { callback: cb, state: st };
    }
  }
  return null;
}

export function savePendingCLIAuth(pending: PendingCLIAuth): void {
  sessionStorage.setItem(CLI_AUTH_STORAGE_KEY, JSON.stringify(pending));
}

export function loadPendingCLIAuth(): PendingCLIAuth | null {
  try {
    const raw = sessionStorage.getItem(CLI_AUTH_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as PendingCLIAuth;
    if (parsed && isValidCLICallback(parsed.callback) && parsed.state) {
      return parsed;
    }
  } catch {
    // ignore malformed storage
  }
  return null;
}

export function clearPendingCLIAuth(): void {
  sessionStorage.removeItem(CLI_AUTH_STORAGE_KEY);
}

// Submit credentials to the CLI's ephemeral localhost callback via hidden POST form
// so the JWT never appears in browser history or URL query parameters.
export function submitTokenToCLICallback(
  pending: PendingCLIAuth,
  token: string,
  username: string,
  method: 'sso' | 'browser',
): void {
  clearPendingCLIAuth();
  const form = document.createElement('form');
  form.method = 'POST';
  form.action = pending.callback;
  form.style.display = 'none';

  const fields: Record<string, string> = {
    token,
    username,
    state: pending.state,
    method,
  };
  for (const [k, v] of Object.entries(fields)) {
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = k;
    input.value = v;
    form.appendChild(input);
  }
  document.body.appendChild(form);
  form.submit();
}
