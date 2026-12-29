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
} from 'lucide-react';
import { api } from '../api';
import { RoleBinding, RoleSpec, ServiceToken, TenantItem, UserItem } from '../types';

export const AccessPage: React.FC = () => {
  const [tab, setTab] = useState<'rbac' | 'tokens' | 'users'>('rbac');
  const [roles, setRoles] = useState<RoleSpec[]>([]);
  const [bindings, setBindings] = useState<RoleBinding[]>([]);
  const [tokens, setTokens] = useState<ServiceToken[]>([]);
  const [users, setUsers] = useState<UserItem[]>([]);
  const [tenants, setTenants] = useState<TenantItem[]>([]);

  // New Role Binding form
  const [showBindForm, setShowBindForm] = useState(false);
  const [bindType, setBindType] = useState<'user' | 'service_token' | 'mtls_cert'>('user');
  const [bindPrincipal, setBindPrincipal] = useState('');
  const [bindRole, setBindRole] = useState('kms-operator');
  const [bindTenant, setBindTenant] = useState('default');

  // New Service Token form
  const [showTokForm, setShowTokForm] = useState(false);
  const [tokName, setTokName] = useState('');
  const [tokRole, setTokRole] = useState('kms-operator');
  const [tokTenant, setTokTenant] = useState('default');
  const [tokTTL, setTokTTL] = useState(90);
  const [newTokenSecret, setNewTokenSecret] = useState('');

  // New User form
  const [showUserForm, setShowUserForm] = useState(false);
  const [uName, setUName] = useState('');
  const [uPass, setUPass] = useState('');

  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [r, b, t, u, tn] = await Promise.all([
      api.get<RoleSpec[]>('/access/roles').catch(() => []),
      api.get<RoleBinding[]>('/access/bindings').catch(() => []),
      api.get<ServiceToken[]>('/access/tokens').catch(() => []),
      api.get<UserItem[]>('/users').catch(() => []),
      api.get<TenantItem[]>('/tenants').catch(() => []),
    ]);
    setRoles(Array.isArray(r) ? r : []);
    setBindings(Array.isArray(b) ? b : []);
    setTokens(Array.isArray(t) ? t : []);
    setUsers(Array.isArray(u) ? u : []);
    setTenants(Array.isArray(tn) ? tn : []);
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreateBinding = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.post('/access/bindings', {
        tenant_id: bindTenant,
        principal_type: bindType,
        principal_id: bindPrincipal,
        role: bindRole,
      });
      setBindPrincipal('');
      setShowBindForm(false);
      setNotice(`Assigned role "${bindRole}" to ${bindType}:${bindPrincipal}`);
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
        ttl_days: Number(tokTTL),
      });
      setNewTokenSecret(res.secret);
      setTokName('');
      setShowTokForm(false);
      setNotice(`Created API token "${res.token.name}". Copy the secret below — it will only be shown once.`);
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Access Control &amp; RBAC</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Unified tenant role-based access for Users, Machine API Tokens, and mTLS / KMIP Certificates
          </p>
        </div>
        <div className="flex gap-2">
          {tab === 'rbac' && (
            <button
              onClick={() => setShowBindForm((v) => !v)}
              className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> Assign Role
            </button>
          )}
          {tab === 'tokens' && (
            <button
              onClick={() => setShowTokForm((v) => !v)}
              className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> New API Token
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
              className="bg-slate-900 border border-indigo-500/30 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-3"
            >
              <select value={bindType} onChange={(e) => setBindType(e.target.value as typeof bindType)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                <option value="user">User</option>
                <option value="mtls_cert">mTLS / KMIP Cert CN</option>
                <option value="service_token">Service Token</option>
              </select>
              <input required placeholder="Principal (username or Cert CN)" value={bindPrincipal} onChange={(e) => setBindPrincipal(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
              <select value={bindRole} onChange={(e) => setBindRole(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>{r.name}</option>
                ))}
              </select>
              <div className="flex gap-2">
                <select value={bindTenant} onChange={(e) => setBindTenant(e.target.value)} className="flex-1 px-2 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white">
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </select>
                <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 text-xs font-medium text-white">Bind</button>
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
              <div key={b.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs">
                <div className="flex items-center gap-2.5">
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
                <button onClick={() => handleDeleteBinding(b.id)} className="text-slate-500 hover:text-red-400">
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
              className="bg-slate-900 border border-indigo-500/30 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-3"
            >
              <input required placeholder="Token Name (e.g. ci-cd-signer)" value={tokName} onChange={(e) => setTokName(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
              <select value={tokRole} onChange={(e) => setTokRole(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>{r.name}</option>
                ))}
              </select>
              <select value={tokTenant} onChange={(e) => setTokTenant(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>{t.name}</option>
                ))}
              </select>
              <div className="flex gap-2">
                <input type="number" min={1} max={3650} value={tokTTL} onChange={(e) => setTokTTL(Number(e.target.value))} className="w-24 px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" title="TTL Days" />
                <button type="submit" className="flex-1 px-4 py-2 rounded-lg bg-indigo-600 text-xs font-medium text-white">Generate</button>
              </div>
            </form>
          )}

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-2">
            {tokens.length === 0 ? (
              <p className="text-sm text-slate-500 py-8 text-center">No machine API tokens created yet.</p>
            ) : (
              tokens.map((t) => (
                <div key={t.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white">{t.name}</span>
                      <span className="font-mono text-slate-400">{t.prefix}</span>
                      <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 font-mono text-[10px]">{t.role}</span>
                      {t.revoked && (
                        <span className="px-2 py-0.5 rounded bg-red-500/15 text-red-300 text-[10px]">REVOKED</span>
                      )}
                    </div>
                    <div className="text-slate-500 mt-1">
                      Tenant: {t.tenant_id}
                      {t.last_used_at ? ` · Last used ${new Date(t.last_used_at).toLocaleString()}` : ' · Never used'}
                    </div>
                  </div>
                  {!t.revoked && (
                    <button onClick={() => handleRevokeToken(t.id)} className="px-2.5 py-1 rounded bg-red-500/15 text-red-300 border border-red-500/30 flex items-center gap-1">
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
