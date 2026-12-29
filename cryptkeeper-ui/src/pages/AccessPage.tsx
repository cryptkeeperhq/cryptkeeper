import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  KeySquare,
  Users,
  Plus,
  Trash2,
  Copy,
  CheckCircle2,
  AlertCircle,
  Ban,
  Filter,
} from 'lucide-react';
import { api } from '../api';
import { ManagedKey, RoleBinding, RoleSpec, SecretPath, ServiceToken, TenantItem, UserItem } from '../types';

const ACTION_OPTIONS: Record<string, string[]> = {
  secret: ['list', 'read', 'create', 'update', 'delete'],
  kms: ['list', 'read', 'create', 'encrypt', 'decrypt', 'sign', 'rotate', 'update'],
  pki: ['list', 'read', 'create', 'revoke'],
  transform: ['list', 'read', 'create', 'encode', 'decode'],
  '*': ['list', 'read', 'create', 'update', 'delete', 'encrypt', 'decrypt', 'sign', 'rotate'],
};

function defaultResourceTypeForRole(role: string): string {
  if (role === 'secrets-editor') return 'secret';
  if (role === 'kms-operator') return 'kms';
  if (role === 'pki-operator') return 'pki';
  return '*';
}

export const AccessPage: React.FC = () => {
  const [tab, setTab] = useState<'rbac' | 'tokens' | 'users'>('rbac');
  const [roles, setRoles] = useState<RoleSpec[]>([]);
  const [bindings, setBindings] = useState<RoleBinding[]>([]);
  const [tokens, setTokens] = useState<ServiceToken[]>([]);
  const [users, setUsers] = useState<UserItem[]>([]);
  const [tenants, setTenants] = useState<TenantItem[]>([]);
  const [secretPaths, setSecretPaths] = useState<SecretPath[]>([]);
  const [kmsKeys, setKmsKeys] = useState<ManagedKey[]>([]);

  // New Role Binding form
  const [showBindForm, setShowBindForm] = useState(false);
  const [bindType, setBindType] = useState<'user' | 'service_token' | 'mtls_cert'>('user');
  const [bindPrincipal, setBindPrincipal] = useState('');
  const [bindRole, setBindRole] = useState('secrets-editor');
  const [bindTenant, setBindTenant] = useState('default');
  const [bindResType, setBindResType] = useState('secret');
  const [bindPatterns, setBindPatterns] = useState('*');
  const [bindActions, setBindActions] = useState<string[]>([]);

  // New Service Token form
  const [showTokForm, setShowTokForm] = useState(false);
  const [tokName, setTokName] = useState('');
  const [tokRole, setTokRole] = useState('kms-operator');
  const [tokTenant, setTokTenant] = useState('default');
  const [tokResType, setTokResType] = useState('kms');
  const [tokPatterns, setTokPatterns] = useState('*');
  const [tokActions, setTokActions] = useState<string[]>([]);
  const [tokTTL, setTokTTL] = useState(90);
  const [newTokenSecret, setNewTokenSecret] = useState('');

  // New User form
  const [showUserForm, setShowUserForm] = useState(false);
  const [uName, setUName] = useState('');
  const [uPass, setUPass] = useState('');

  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [r, b, t, u, tn, sp, kk] = await Promise.all([
      api.get<RoleSpec[]>('/access/roles').catch(() => []),
      api.get<RoleBinding[]>('/access/bindings').catch(() => []),
      api.get<ServiceToken[]>('/access/tokens').catch(() => []),
      api.get<UserItem[]>('/users').catch(() => []),
      api.get<TenantItem[]>('/tenants').catch(() => []),
      api.get<SecretPath[]>('/paths').catch(() => []),
      api.get<ManagedKey[]>('/kms/keys').catch(() => []),
    ]);
    setRoles(Array.isArray(r) ? r : []);
    setBindings(Array.isArray(b) ? b : []);
    setTokens(Array.isArray(t) ? t : []);
    setUsers(Array.isArray(u) ? u : []);
    setTenants(Array.isArray(tn) ? tn : []);
    setSecretPaths(Array.isArray(sp) ? sp : []);
    setKmsKeys(Array.isArray(kk) ? kk : []);
  };

  useEffect(() => {
    load();
  }, []);

  const parsePatterns = (raw: string) =>
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const appendPattern = (current: string, val: string, setter: (v: string) => void) => {
    const existing = parsePatterns(current).filter((p) => p !== '*');
    if (!existing.includes(val)) existing.push(val);
    setter(existing.join(', '));
  };

  const toggleAction = (action: string, list: string[], setter: (v: string[]) => void) => {
    setter(list.includes(action) ? list.filter((a) => a !== action) : [...list, action]);
  };

  const handleCreateBinding = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.post('/access/bindings', {
        tenant_id: bindTenant,
        principal_type: bindType,
        principal_id: bindPrincipal,
        role: bindRole,
        resource_type: bindResType,
        resource_patterns: parsePatterns(bindPatterns),
        actions: bindActions,
      });
      setBindPrincipal('');
      setBindPatterns('*');
      setBindActions([]);
      setShowBindForm(false);
      setNotice(`Assigned scoped role "${bindRole}" to ${bindType}:${bindPrincipal}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create role binding');
    }
  };

  const handleDeleteBinding = async (id: string) => {
    setError('');
    try {
      await api.del(`/access/bindings/${id}`);
      setNotice('Removed role binding');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete binding');
    }
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const res = await api.post<{ token: ServiceToken; secret: string }>('/access/tokens', {
        name: tokName,
        tenant_id: tokTenant,
        role: tokRole,
        resource_type: tokResType,
        resource_patterns: parsePatterns(tokPatterns),
        actions: tokActions,
        ttl_days: Number(tokTTL),
      });
      setNewTokenSecret(res.secret);
      setTokName('');
      setTokPatterns('*');
      setTokActions([]);
      setShowTokForm(false);
      setNotice(`Created scoped API token "${res.token.name}". Copy the secret below — it will only be shown once.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create token');
    }
  };

  const handleRevokeToken = async (id: string) => {
    setError('');
    try {
      await api.del(`/access/tokens/${id}`);
      setNotice('API token revoked');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke token');
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.post('/users', { username: uName, password: uPass, name: uName });
      setUName('');
      setUPass('');
      setShowUserForm(false);
      setNotice(`Created user "${uName}"`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create user');
    }
  };

  const renderScopeChips = (resType?: string, patterns?: string[], actions?: string[]) => {
    const pats = patterns && patterns.length > 0 ? patterns : ['*'];
    const rt = resType || '*';
    const isWildcard = rt === '*' && pats.length === 1 && pats[0] === '*';
    return (
      <div className="flex flex-wrap items-center gap-1.5 mt-1">
        <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px] flex items-center gap-1">
          <Filter className="w-2.5 h-2.5 text-indigo-400" />
          {isWildcard ? 'scope: all (*)' : `${rt}: ${pats.join(', ')}`}
        </span>
        {actions && actions.length > 0 && (
          <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-mono text-[10px]">
            actions: {actions.join(', ')}
          </span>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Access Control &amp; Granular RBAC</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Resource-scoped RBAC for Users, Machine API Tokens &amp; mTLS Certs — restrict access to specific secret namespaces, KMS keys, or actions
          </p>
        </div>
        <div className="flex gap-2">
          {tab === 'rbac' && (
            <button
              onClick={() => setShowBindForm((v) => !v)}
              className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> Assign Scoped Role
            </button>
          )}
          {tab === 'tokens' && (
            <button
              onClick={() => setShowTokForm((v) => !v)}
              className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> New Scoped API Token
            </button>
          )}
          {tab === 'users' && (
            <button
              onClick={() => setShowUserForm((v) => !v)}
              className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> Add User
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" /> {notice}
        </div>
      )}
      {error && (
        <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" /> {error}
        </div>
      )}

      {newTokenSecret && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-amber-300">
              New Machine API Token (Save Now — Shown Once)
            </span>
            <button
              onClick={() => {
                navigator.clipboard.writeText(newTokenSecret);
                setNotice('Copied API token to clipboard');
              }}
              className="text-xs text-indigo-300 flex items-center gap-1"
            >
              <Copy className="w-3.5 h-3.5" /> Copy
            </button>
          </div>
          <div className="font-mono text-xs text-white bg-slate-950 p-2.5 rounded-lg break-all">
            {newTokenSecret}
          </div>
          <div className="text-[11px] text-slate-400">
            Use as <code className="text-slate-200">Authorization: Bearer {newTokenSecret.slice(0, 14)}…</code> for REST KMS, PKI, Secrets &amp; Cloud EKM calls.
          </div>
        </div>
      )}

      {/* Tabs */}
      <div className="flex gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'rbac', label: `Role Bindings (${bindings.length})`, icon: ShieldCheck },
          { id: 'tokens', label: `API Tokens (${tokens.length})`, icon: KeySquare },
          { id: 'users', label: `Users (${users.length})`, icon: Users },
        ].map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            onClick={() => setTab(id as typeof tab)}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium flex items-center gap-2 transition ${
              tab === id
                ? 'bg-indigo-600 text-white'
                : 'bg-slate-900 text-slate-400 hover:text-white border border-slate-800'
            }`}
          >
            <Icon className="w-3.5 h-3.5" /> {label}
          </button>
        ))}
      </div>

      {/* RBAC Tab */}
      {tab === 'rbac' && (
        <div className="space-y-5">
          {showBindForm && (
            <form
              onSubmit={handleCreateBinding}
              className="bg-slate-900 border border-indigo-500/30 rounded-xl p-5 space-y-4"
            >
              <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Principal Type</label>
                  <select value={bindType} onChange={(e) => setBindType(e.target.value as typeof bindType)} className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                    <option value="user">User</option>
                    <option value="mtls_cert">mTLS / KMIP Cert CN</option>
                    <option value="service_token">Service Token</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Principal (Username or Cert CN)</label>
                  <input required placeholder="e.g. jack or kmip-client" value={bindPrincipal} onChange={(e) => setBindPrincipal(e.target.value)} className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Role</label>
                  <select
                    value={bindRole}
                    onChange={(e) => {
                      setBindRole(e.target.value);
                      setBindResType(defaultResourceTypeForRole(e.target.value));
                      setBindActions([]);
                    }}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                  >
                    {roles.map((r) => (
                      <option key={r.id} value={r.id}>{r.name}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Tenant</label>
                  <select value={bindTenant} onChange={(e) => setBindTenant(e.target.value)} className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                    {tenants.map((t) => (
                      <option key={t.id} value={t.id}>{t.name}</option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Granular Resource Scope Section */}
              <div className="pt-3 border-t border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Resource Scope Type</label>
                  <select
                    value={bindResType}
                    onChange={(e) => {
                      setBindResType(e.target.value);
                      setBindActions([]);
                    }}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                  >
                    <option value="*">All Resources (*)</option>
                    <option value="secret">Secrets Namespaces</option>
                    <option value="kms">KMS Keys</option>
                    <option value="pki">PKI Sub-CAs</option>
                    <option value="transform">Transform Rules</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs text-slate-400 mb-1">
                    Resource Patterns (comma-separated globs, e.g. <code className="text-indigo-300">/projects/foo/*</code> or <code className="text-indigo-300">prod-pqc-*</code>)
                  </label>
                  <input
                    value={bindPatterns}
                    onChange={(e) => setBindPatterns(e.target.value)}
                    placeholder="* (all) or /projects/foo/*, /projects/payments"
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
                  />
                  {/* Quick-pick chips from existing namespaces / keys */}
                  {bindResType === 'secret' && secretPaths.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 mt-1.5">
                      {secretPaths.map((p) => (
                        <button
                          type="button"
                          key={p.id}
                          onClick={() => appendPattern(bindPatterns, p.path, setBindPatterns)}
                          className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-indigo-500/40 text-[11px] font-mono text-indigo-300"
                        >
                          + {p.path}
                        </button>
                      ))}
                    </div>
                  )}
                  {bindResType === 'kms' && kmsKeys.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 mt-1.5">
                      {kmsKeys.slice(0, 8).map((k) => (
                        <button
                          type="button"
                          key={k.id}
                          onClick={() => appendPattern(bindPatterns, k.name, setBindPatterns)}
                          className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-indigo-500/40 text-[11px] font-mono text-indigo-300"
                        >
                          + {k.name}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1.5">
                  Optional Action Restriction (leave unchecked for full role defaults)
                </label>
                <div className="flex flex-wrap gap-2">
                  {(ACTION_OPTIONS[bindResType] || ACTION_OPTIONS['*']).map((act) => (
                    <button
                      type="button"
                      key={act}
                      onClick={() => toggleAction(act, bindActions, setBindActions)}
                      className={`px-2.5 py-1 rounded-lg text-xs font-mono border transition ${
                        bindActions.includes(act)
                          ? 'bg-indigo-600/20 border-indigo-500 text-indigo-300'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-white'
                      }`}
                    >
                      {act}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setShowBindForm(false)} className="px-3.5 py-2 rounded-lg bg-slate-800 text-xs text-slate-300">Cancel</button>
                <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">Create Scoped Binding</button>
              </div>
            </form>
          )}

          {/* Built-in Roles Overview */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            {roles.map((r) => (
              <div key={r.id} className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-800">
                <div className="text-xs font-semibold text-white">{r.name}</div>
                <div className="text-[11px] text-slate-400 mt-1">{r.description}</div>
                <div className="flex flex-wrap gap-1 mt-2">
                  {r.permissions.map((p) => (
                    <span key={p} className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 font-mono text-[10px] text-indigo-300">
                      {p}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-2">
            <h3 className="text-sm font-semibold text-white mb-2">Active Role Bindings</h3>
            {bindings.map((b) => (
              <div key={b.id} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
                      {b.principal_type}
                    </span>
                    <span className="font-semibold text-white">{b.principal_id}</span>
                    <span className="text-slate-500">→</span>
                    <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 font-mono">
                      {b.role}
                    </span>
                    <span className="text-slate-500 font-mono">tenant:{b.tenant_id}</span>
                  </div>
                  {renderScopeChips(b.resource_type, b.resource_patterns, b.actions)}
                </div>
                <button onClick={() => handleDeleteBinding(b.id)} className="text-slate-500 hover:text-red-400 shrink-0">
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* API Tokens Tab */}
      {tab === 'tokens' && (
        <div className="space-y-4">
          {showTokForm && (
            <form
              onSubmit={handleCreateToken}
              className="bg-slate-900 border border-indigo-500/30 rounded-xl p-5 space-y-4"
            >
              <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                <input required placeholder="Token Name (e.g. billing-ci)" value={tokName} onChange={(e) => setTokName(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
                <select
                  value={tokRole}
                  onChange={(e) => {
                    setTokRole(e.target.value);
                    setTokResType(defaultResourceTypeForRole(e.target.value));
                    setTokActions([]);
                  }}
                  className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                >
                  {roles.map((r) => (
                    <option key={r.id} value={r.id}>{r.name}</option>
                  ))}
                </select>
                <select value={tokTenant} onChange={(e) => setTokTenant(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </select>
                <input type="number" min={1} max={3650} value={tokTTL} onChange={(e) => setTokTTL(Number(e.target.value))} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" placeholder="TTL Days" title="TTL Days" />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <select value={tokResType} onChange={(e) => { setTokResType(e.target.value); setTokActions([]); }} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                  <option value="*">All Resources (*)</option>
                  <option value="secret">Secrets Namespaces</option>
                  <option value="kms">KMS Keys</option>
                  <option value="pki">PKI Sub-CAs</option>
                  <option value="transform">Transform Rules</option>
                </select>
                <input
                  value={tokPatterns}
                  onChange={(e) => setTokPatterns(e.target.value)}
                  placeholder="Resource patterns (e.g. billing-*, /projects/foo/*)"
                  className="md:col-span-2 px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {(ACTION_OPTIONS[tokResType] || ACTION_OPTIONS['*']).map((act) => (
                    <button
                      type="button"
                      key={act}
                      onClick={() => toggleAction(act, tokActions, setTokActions)}
                      className={`px-2 py-1 rounded text-xs font-mono border ${
                        tokActions.includes(act)
                          ? 'bg-indigo-600/20 border-indigo-500 text-indigo-300'
                          : 'bg-slate-950 border-slate-800 text-slate-400'
                      }`}
                    >
                      {act}
                    </button>
                  ))}
                </div>
                <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">Generate Scoped Token</button>
              </div>
            </form>
          )}

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-2">
            {tokens.length === 0 ? (
              <p className="text-sm text-slate-500 py-8 text-center">No machine API tokens created yet.</p>
            ) : (
              tokens.map((t) => (
                <div key={t.id} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-white">{t.name}</span>
                      <span className="font-mono text-slate-400">{t.prefix}</span>
                      <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 font-mono text-[10px]">{t.role}</span>
                      {t.revoked && (
                        <span className="px-2 py-0.5 rounded bg-red-500/15 text-red-300 text-[10px]">REVOKED</span>
                      )}
                    </div>
                    {renderScopeChips(t.resource_type, t.resource_patterns, t.actions)}
                    <div className="text-slate-500 mt-1">
                      Tenant: {t.tenant_id}
                      {t.last_used_at ? ` · Last used ${new Date(t.last_used_at).toLocaleString()}` : ' · Never used'}
                    </div>
                  </div>
                  {!t.revoked && (
                    <button onClick={() => handleRevokeToken(t.id)} className="px-2.5 py-1 rounded bg-red-500/15 text-red-300 border border-red-500/30 flex items-center gap-1 shrink-0">
                      <Ban className="w-3 h-3" /> Revoke
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Users Tab */}
      {tab === 'users' && (
        <div className="space-y-4">
          {showUserForm && (
            <form onSubmit={handleCreateUser} className="bg-slate-900 border border-indigo-500/30 rounded-xl p-5 flex flex-wrap gap-3">
              <input required placeholder="Username" value={uName} onChange={(e) => setUName(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
              <input required type="password" placeholder="Password" value={uPass} onChange={(e) => setUPass(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
              <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 text-xs font-medium text-white">Create User</button>
            </form>
          )}
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-2">
            {users.map((u) => (
              <div key={u.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs">
                <span className="font-medium text-white">{u.username}</span>
                <span className="font-mono text-slate-500">{u.id}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
