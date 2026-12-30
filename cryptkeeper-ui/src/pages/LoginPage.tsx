import React, { useEffect, useState } from 'react';
import { Shield, Lock, ArrowRight, AlertCircle, CheckCircle2, Globe, Terminal } from 'lucide-react';
import { api, setAuthSession } from '../api';
import {
  PendingCLIAuth,
  extractCLIAuthFromLocation,
  loadPendingCLIAuth,
  savePendingCLIAuth,
  submitTokenToCLICallback,
} from '../utils/cliAuth';

interface PublicOIDC {
  id: string;
  name: string;
  issuer_url: string;
}

interface Props {
  onAuthenticated: (username: string) => void;
}

export const LoginPage: React.FC<Props> = ({ onAuthenticated }) => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [oidcProviders, setOidcProviders] = useState<PublicOIDC[]>([]);
  const [pendingCLI, setPendingCLI] = useState<PendingCLIAuth | null>(() => {
    const fromURL = extractCLIAuthFromLocation();
    if (fromURL) {
      savePendingCLIAuth(fromURL);
      return fromURL;
    }
    return loadPendingCLIAuth();
  });

  useEffect(() => {
    // Capture CLI callback params if navigated directly to #/login?cli_callback=...
    const fromURL = extractCLIAuthFromLocation();
    if (fromURL) {
      savePendingCLIAuth(fromURL);
      setPendingCLI(fromURL);
    }

    // Handle OIDC SSO redirect callback (#/overview?sso_token=...&sso_user=...)
    const hash = window.location.hash;
    const qIdx = hash.indexOf('?');
    if (qIdx !== -1) {
      const params = new URLSearchParams(hash.slice(qIdx + 1));
      const ssoToken = params.get('sso_token');
      const ssoUser = params.get('sso_user') || 'sso-user';
      if (ssoToken) {
        setAuthSession(ssoToken, ssoUser);
        const cli = loadPendingCLIAuth();
        if (cli) {
          submitTokenToCLICallback(cli, ssoToken, ssoUser, 'sso');
          return;
        }
        window.location.hash = '#/overview';
        onAuthenticated(ssoUser);
        return;
      }
    }
    api.get<PublicOIDC[]>('/auth/oidc/providers').then((list) => {
      if (Array.isArray(list)) setOidcProviders(list);
    }).catch(() => {});
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSuccess('');
    setLoading(true);

    try {
      if (mode === 'register') {
        await api.post('/register', { username, password, name: name || username });
        setSuccess('Account created! Signing you in...');
      }
      const res = await api.post<{ token: string; username: string }>('/auth/user', {
        username,
        password,
      });
      const resolvedUser = res.username || username;
      setAuthSession(res.token, resolvedUser);
      const cli = pendingCLI || loadPendingCLIAuth();
      if (cli) {
        submitTokenToCLICallback(cli, res.token, resolvedUser, 'browser');
        return;
      }
      onAuthenticated(resolvedUser);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-6">
      <div className="w-full max-w-md">
        <div className="flex flex-col items-center mb-8">
          <div className="w-14 h-14 rounded-2xl bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center mb-4">
            <Shield className="w-7 h-7 text-indigo-400" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">CryptKeeper</h1>
          <p className="text-sm text-slate-400 mt-1">
            Post-Quantum Secrets, KMaaS &amp; KMIP Console
          </p>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 shadow-2xl">
          {pendingCLI && (
            <div className="mb-4 p-3 rounded-xl bg-indigo-500/10 border border-indigo-500/30 text-indigo-200 text-xs flex items-start gap-2.5">
              <Terminal className="w-4 h-4 text-indigo-400 mt-0.5 shrink-0" />
              <div>
                <div className="font-semibold text-white">Authorizing CryptKeeper CLI</div>
                <div className="text-slate-300 mt-0.5">
                  Sign in via SSO or password below to send a session token back to your terminal.
                </div>
              </div>
            </div>
          )}
          <div className="grid grid-cols-2 gap-1 p-1 bg-slate-950 rounded-xl mb-6 border border-slate-800">
            <button
              type="button"
              onClick={() => { setMode('login'); setError(''); setSuccess(''); }}
              className={`py-2 text-sm font-medium rounded-lg transition ${
                mode === 'login'
                  ? 'bg-indigo-600 text-white shadow'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => { setMode('register'); setError(''); setSuccess(''); }}
              className={`py-2 text-sm font-medium rounded-lg transition ${
                mode === 'register'
                  ? 'bg-indigo-600 text-white shadow'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Create Account
            </button>
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-start gap-2">
              <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {success && (
            <div className="mb-4 p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0" />
              <span>{success}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1.5">
                  Display Name
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Admin"
                  className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Username</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-indigo-500"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-medium text-sm rounded-xl transition flex items-center justify-center gap-2"
            >
              <Lock className="w-4 h-4" />
              <span>{loading ? 'Authenticating...' : mode === 'login' ? 'Sign In' : 'Create Account'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          <div className="mt-5 pt-5 border-t border-slate-800 space-y-2">
            <div className="text-[11px] uppercase tracking-wider text-slate-500 text-center mb-2">
              Single Sign-On (OIDC)
            </div>
            {oidcProviders.length > 0 ? (
              oidcProviders.map((p) => (
                <a
                  key={p.id}
                  href={`/api/auth/oidc/${p.id}/login?return_url=${encodeURIComponent(window.location.origin)}`}
                  className="w-full py-2.5 px-4 bg-slate-950 hover:bg-slate-800 border border-slate-800 hover:border-indigo-500/40 text-white font-medium text-sm rounded-xl transition flex items-center justify-center gap-2"
                >
                  <Globe className="w-4 h-4 text-indigo-400" />
                  <span>Continue with {p.name}</span>
                </a>
              ))
            ) : (
              <div className="text-center text-xs text-slate-500 py-1.5 px-3 rounded-lg bg-slate-950/60 border border-slate-800/80">
                Sign in with an admin account and configure Entra ID, Okta, or Google under{' '}
                <span className="text-indigo-400 font-medium">Access &amp; RBAC → OIDC / SSO</span> to enable SSO buttons here.
              </div>
            )}
          </div>
        </div>

        <p className="text-center text-xs text-slate-500 mt-6">
          REST HTTPS :8000 · KMIP mTLS :5696 · Encrypted WAL Enabled
        </p>
      </div>
    </div>
  );
};
