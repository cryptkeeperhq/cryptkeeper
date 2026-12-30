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
  Scale,
  Lock,
  Globe,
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

interface QuorumReq {
  id: string;
  action: string;
  resource_id: string;
  resource_name: string;
  reason?: string;
  requested_by: string;
  approved_by?: string;
  status: 'pending' | 'executed' | 'rejected';
  result_note?: string;
  created_at: string;
}

interface SealInfo {
  sealed: boolean;
  shamir_initialized: boolean;
  shares_total: number;
  shares_threshold: number;
  shares_provided: number;
  key_fingerprint?: string;
  auto_unseal_backend?: string;
}

interface OIDCProviderItem {
  id: string;
  name: string;
  issuer_url: string;
  client_id: string;
  groups_claim: string;
  default_role: string;
  group_mappings?: { group: string; role: string; resource_patterns?: string[] }[];
  enabled: boolean;
}

interface AdminFeatures {
  transform: boolean;
  sync: boolean;
  pki: boolean;
  acme: boolean;
  kmip: boolean;
  webhooks: boolean;
  siem: boolean;
  quorum_destroy: boolean;
}

const DEFAULT_FEATURES: AdminFeatures = {
  transform: true,
  sync: true,
  pki: true,
  acme: true,
  kmip: true,
  webhooks: true,
  siem: true,
  quorum_destroy: true,
};

const FEATURE_META: { key: keyof AdminFeatures; label: string; desc: string }[] = [
  { key: 'transform', label: 'Transform Engine (FPE / Masking / PII Guard)', desc: 'Disable to block all /api/transform/* endpoints and hide Transform from the console.' },
  { key: 'sync', label: 'External Secrets Sync', desc: 'Disable to block /api/sync/* rules and outbound secret synchronization.' },
  { key: 'pki', label: 'Offline-Root PKI & Intermediate CAs', desc: 'Disable to block /api/pki/v2/* issuance and hide PKI from the console.' },
  { key: 'acme', label: 'ACME v2 Auto-Enrollment', desc: 'Disable to turn off /api/acme/* directory and automated certificate enrollment.' },
  { key: 'kmip', label: 'OASIS KMIP Server (:5696)', desc: 'Disable to reject all incoming KMIP mTLS operations immediately across all HA pods.' },
  { key: 'webhooks', label: 'Signed Event Webhooks', desc: 'Disable to block /api/webhooks/* management and outbound event delivery.' },
  { key: 'siem', label: 'SIEM Streaming & Audit Export', desc: 'Disable to block /api/siem/* configuration and /api/wal/export.' },
  { key: 'quorum_destroy', label: 'Enforce Dual-Control Quorum on Key Destroy', desc: 'When enabled, direct key destruction via REST, KMIP, and CLI is blocked until a second admin approves.' },
];

export const AccessPage: React.FC = () => {
  const [tab, setTab] = useState<'rbac' | 'tokens' | 'users' | 'oidc' | 'quorum' | 'security'>('rbac');
  const [features, setFeatures] = useState<AdminFeatures>(DEFAULT_FEATURES);
  const [roles, setRoles] = useState<RoleSpec[]>([]);
  const [bindings, setBindings] = useState<RoleBinding[]>([]);
  const [tokens, setTokens] = useState<ServiceToken[]>([]);
  const [users, setUsers] = useState<UserItem[]>([]);
  const [tenants, setTenants] = useState<TenantItem[]>([]);
  const [secretPaths, setSecretPaths] = useState<SecretPath[]>([]);
  const [kmsKeys, setKmsKeys] = useState<ManagedKey[]>([]);
  const [quorumReqs, setQuorumReqs] = useState<QuorumReq[]>([]);
  const [sealInfo, setSealInfo] = useState<SealInfo | null>(null);
  const [shamirShares, setShamirShares] = useState<string[]>([]);
  const [unsealInput, setUnsealInput] = useState('');
  const [webhookURL, setWebhookURL] = useState('');
  const [oidcList, setOidcList] = useState<OIDCProviderItem[]>([]);
  const [oidcName, setOidcName] = useState('');
  const [oidcIssuer, setOidcIssuer] = useState('');
  const [oidcClientId, setOidcClientId] = useState('');
  const [oidcClientSecret, setOidcClientSecret] = useState('');
  const [oidcGroup, setOidcGroup] = useState('');
  const [oidcRole, setOidcRole] = useState('secrets-editor');
  const [oidcPatterns, setOidcPatterns] = useState('/projects/*');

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
    const [r, b, t, u, tn, sp, kk, qr, si, wh, op, ft] = await Promise.all([
      api.get<RoleSpec[]>('/access/roles').catch(() => []),
      api.get<RoleBinding[]>('/access/bindings').catch(() => []),
      api.get<ServiceToken[]>('/access/tokens').catch(() => []),
      api.get<UserItem[]>('/users').catch(() => []),
      api.get<TenantItem[]>('/tenants').catch(() => []),
      api.get<SecretPath[]>('/paths').catch(() => []),
      api.get<ManagedKey[]>('/kms/keys').catch(() => []),
      api.get<QuorumReq[]>('/quorum/requests').catch(() => []),
      api.get<SealInfo>('/admin/seal/status').catch(() => null),
      api.get<{ webhook_url: string }>('/alerts/webhook').catch(() => ({ webhook_url: '' })),
      api.get<OIDCProviderItem[]>('/access/oidc/providers').catch(() => []),
      api.get<AdminFeatures>('/admin/features').catch(() => DEFAULT_FEATURES),
    ]);
    setRoles(Array.isArray(r) ? r : []);
    setBindings(Array.isArray(b) ? b : []);
    setTokens(Array.isArray(t) ? t : []);
    setUsers(Array.isArray(u) ? u : []);
    setTenants(Array.isArray(tn) ? tn : []);
    setSecretPaths(Array.isArray(sp) ? sp : []);
    setKmsKeys(Array.isArray(kk) ? kk : []);
    setQuorumReqs(Array.isArray(qr) ? qr : []);
    setSealInfo(si);
    setWebhookURL(wh?.webhook_url || '');
    setOidcList(Array.isArray(op) ? op : []);
    if (ft) setFeatures({ ...DEFAULT_FEATURES, ...ft });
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
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'rbac', label: `Role Bindings (${bindings.length})`, icon: ShieldCheck },
          { id: 'tokens', label: `API Tokens (${tokens.length})`, icon: KeySquare },
          { id: 'users', label: `Users (${users.length})`, icon: Users },
          { id: 'oidc', label: `OIDC / SSO (${oidcList.length})`, icon: Globe },
          { id: 'quorum', label: `Quorum Approvals (${quorumReqs.filter((q) => q.status === 'pending').length})`, icon: Scale },
          { id: 'security', label: 'Shamir Seal & Alerts', icon: Lock },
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

      {/* OIDC / SSO Providers Tab */}
      {tab === 'oidc' && (
        <div className="space-y-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setError('');
              try {
                await api.post('/access/oidc/providers', {
                  name: oidcName,
                  issuer_url: oidcIssuer,
                  client_id: oidcClientId,
                  client_secret: oidcClientSecret,
                  group_mappings: oidcGroup
                    ? [{ group: oidcGroup, role: oidcRole, resource_patterns: parsePatterns(oidcPatterns) }]
                    : [],
                });
                setOidcName('');
                setOidcIssuer('');
                setOidcClientId('');
                setOidcClientSecret('');
                setOidcGroup('');
                setNotice('Configured OIDC / SSO Provider — login button now active on Sign In screen!');
                await load();
              } catch (err) {
                setError(err instanceof Error ? err.message : 'Failed to create OIDC provider');
              }
            }}
            className="bg-slate-900 border border-indigo-500/30 rounded-xl p-5 space-y-3"
          >
            <div className="text-sm font-semibold text-white">Add OIDC / SSO Identity Provider (Entra ID, Okta, Google, Keycloak, K8s OIDC)</div>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <input required placeholder="Provider Name (e.g. Entra ID)" value={oidcName} onChange={(e) => setOidcName(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
              <input required placeholder="Issuer URL (https://...)" value={oidcIssuer} onChange={(e) => setOidcIssuer(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white" />
              <input required placeholder="Client ID" value={oidcClientId} onChange={(e) => setOidcClientId(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white" />
              <input type="password" placeholder="Client Secret (optional for PKCE)" value={oidcClientSecret} onChange={(e) => setOidcClientSecret(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
            </div>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <input placeholder="IdP Group Claim (e.g. platform-admins)" value={oidcGroup} onChange={(e) => setOidcGroup(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white" />
              <select value={oidcRole} onChange={(e) => setOidcRole(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white">
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>{r.name}</option>
                ))}
              </select>
              <input placeholder="Resource Patterns (e.g. /projects/*)" value={oidcPatterns} onChange={(e) => setOidcPatterns(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white" />
              <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">Add OIDC Provider</button>
            </div>
          </form>

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-2">
            {oidcList.length === 0 ? (
              <p className="text-sm text-slate-500 py-6 text-center">No OIDC / SSO providers configured yet.</p>
            ) : (
              oidcList.map((p) => (
                <div key={p.id} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white">{p.name}</span>
                      <span className="font-mono text-indigo-300">{p.issuer_url}</span>
                    </div>
                    <div className="text-slate-500 font-mono mt-1">
                      Client ID: {p.client_id} · Workload Exchange: POST /api/auth/oidc/{p.id}/exchange
                    </div>
                  </div>
                  <button
                    onClick={async () => {
                      await api.del(`/access/oidc/providers/${p.id}`);
                      setNotice('Removed OIDC provider');
                      await load();
                    }}
                    className="text-slate-500 hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Dual-Control Quorum Approvals Tab */}
      {tab === 'quorum' && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Dual-Control Quorum Approvals</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              High-risk destructive actions (key destruction, Sub-CA/cert revocation) require approval from a second administrator. Self-approval is blocked.
            </p>
          </div>
          {quorumReqs.length === 0 ? (
            <p className="text-sm text-slate-500 py-8 text-center">
              No quorum requests yet. Trigger one via &ldquo;Quorum Destroy&rdquo; on any key in KMS &amp; PQC Keys.
            </p>
          ) : (
            <div className="space-y-2">
              {quorumReqs.map((q) => (
                <div key={q.id} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 font-mono text-[10px]">
                        {q.action}
                      </span>
                      <span className="font-semibold text-white">{q.resource_name || q.resource_id}</span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          q.status === 'executed'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : q.status === 'rejected'
                            ? 'bg-red-500/15 text-red-300'
                            : 'bg-amber-500/15 text-amber-300'
                        }`}
                      >
                        {q.status}
                      </span>
                    </div>
                    <div className="text-slate-400 mt-1">
                      Requested by <span className="text-white font-medium">{q.requested_by}</span>
                      {q.approved_by ? ` · Resolved by ${q.approved_by}` : ''}
                      {q.result_note ? ` · ${q.result_note}` : q.reason ? ` · ${q.reason}` : ''}
                    </div>
                  </div>
                  {q.status === 'pending' && (
                    <div className="flex gap-2">
                      <button
                        onClick={async () => {
                          setError('');
                          try {
                            await api.post(`/quorum/requests/${q.id}/approve`);
                            setNotice(`Approved & executed ${q.action} on ${q.resource_name}`);
                            await load();
                          } catch (err) {
                            setError(err instanceof Error ? err.message : 'Approval failed');
                          }
                        }}
                        className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium"
                      >
                        Approve &amp; Execute
                      </button>
                      <button
                        onClick={async () => {
                          setError('');
                          await api.post(`/quorum/requests/${q.id}/reject`);
                          setNotice('Quorum request rejected');
                          await load();
                        }}
                        className="px-3 py-1.5 rounded-lg bg-red-500/15 text-red-300 border border-red-500/30"
                      >
                        Reject
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Shamir M-of-N Seal / Auto-Unseal & Alert Webhook Tab */}
      {tab === 'security' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-white">Shamir M-of-N Barrier Seal &amp; Auto-Unseal</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Pure-Go GF(256) Shamir Secret Sharing (3-of-5) or KMS/HSM Auto-Unseal
                </p>
              </div>
              <span
                className={`px-2.5 py-1 rounded-full text-xs font-semibold ${
                  sealInfo?.sealed ? 'bg-red-500/15 text-red-300' : 'bg-emerald-500/15 text-emerald-300'
                }`}
              >
                {sealInfo?.sealed ? 'SEALED' : 'UNSEALED'}
              </span>
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                onClick={async () => {
                  setError('');
                  try {
                    const res = await api.post<{ shares: string[]; key_fingerprint: string }>('/admin/seal/init', {
                      shares: 5,
                      threshold: 3,
                      auto_unseal_backend: 'postgres',
                    });
                    setShamirShares(res.shares);
                    setNotice(`Initialized 3-of-5 Shamir Barrier Key (fingerprint ${res.key_fingerprint}). Save shares below!`);
                    await load();
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'Init Shamir failed');
                  }
                }}
                className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white"
              >
                Initialize 3-of-5 Shamir + Auto-Unseal
              </button>
              <button
                onClick={async () => {
                  await api.post('/admin/seal');
                  setNotice('Barrier sealed');
                  await load();
                }}
                className="px-3.5 py-2 rounded-lg bg-amber-500/15 text-amber-300 border border-amber-500/30 text-xs"
              >
                Seal Barrier
              </button>
              {sealInfo?.sealed && (
                <button
                  onClick={async () => {
                    setError('');
                    try {
                      await api.post('/admin/unseal', {});
                      setNotice('Barrier auto-unsealed via backend KEK!');
                      await load();
                    } catch (err) {
                      setError(err instanceof Error ? err.message : 'Auto-unseal failed');
                    }
                  }}
                  className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white"
                >
                  Auto-Unseal via Backend
                </button>
              )}
            </div>

            {sealInfo?.sealed && (
              <div className="flex gap-2">
                <input
                  value={unsealInput}
                  onChange={(e) => setUnsealInput(e.target.value)}
                  placeholder={`Paste Shamir share (${sealInfo.shares_provided}/${sealInfo.shares_threshold} provided)...`}
                  className="flex-1 px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white"
                />
                <button
                  onClick={async () => {
                    setError('');
                    try {
                      const res = await api.post<{ sealed: boolean; shares_provided: number }>('/admin/unseal', { share: unsealInput.trim() });
                      setUnsealInput('');
                      setNotice(res.sealed ? `Accepted share (${res.shares_provided}/${sealInfo.shares_threshold})` : 'Vault unsealed via Shamir threshold!');
                      await load();
                    } catch (err) {
                      setError(err instanceof Error ? err.message : 'Unseal share failed');
                    }
                  }}
                  className="px-3.5 py-2 rounded-lg bg-indigo-600 text-xs text-white"
                >
                  Submit Share
                </button>
              </div>
            )}

            {shamirShares.length > 0 && (
              <div className="p-3 rounded-lg bg-slate-950 border border-amber-500/30 space-y-1.5">
                <div className="text-[11px] font-semibold text-amber-300">Shamir Shares (3-of-5 — Store Offline)</div>
                {shamirShares.map((s, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-300 break-all">
                    Share #{i + 1}: {s}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Global Admin Control Plane — Module &amp; Policy Toggles</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Enable or disable CryptKeeper subsystems cluster-wide. Changes take effect immediately across all HA replicas and are recorded in the encrypted WAL.
              </p>
            </div>
            <div className="divide-y divide-slate-800/80">
              {FEATURE_META.map((item) => {
                const enabled = features[item.key];
                return (
                  <div key={item.key} className="py-3 flex items-center justify-between gap-4">
                    <div>
                      <div className="text-xs font-semibold text-white">{item.label}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{item.desc}</div>
                    </div>
                    <button
                      type="button"
                      onClick={async () => {
                        setError('');
                        const next = { ...features, [item.key]: !enabled };
                        try {
                          const saved = await api.put<AdminFeatures>('/admin/features', next);
                          setFeatures(saved);
                          window.dispatchEvent(new CustomEvent('ck:features-updated', { detail: saved }));
                          setNotice(`${item.label} ${saved[item.key] ? 'enabled' : 'disabled'} cluster-wide`);
                        } catch (err) {
                          setError(err instanceof Error ? err.message : 'Failed to update admin feature flags');
                        }
                      }}
                      className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition shrink-0 ${
                        enabled
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30 hover:bg-emerald-500/25'
                          : 'bg-slate-800 text-slate-400 border-slate-700 hover:text-white'
                      }`}
                    >
                      {enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Rotation &amp; Quorum Alert Webhook (Slack / Teams / SIEM)</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Receive real-time JSON notifications whenever keys auto-rotate, certificates near expiry, or quorum approvals are requested/executed.
              </p>
            </div>
            <div className="flex gap-2">
              <input
                value={webhookURL}
                onChange={(e) => setWebhookURL(e.target.value)}
                placeholder="https://hooks.slack.com/services/..."
                className="flex-1 px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white"
              />
              <button
                onClick={async () => {
                  setError('');
                  await api.put('/alerts/webhook', { webhook_url: webhookURL });
                  setNotice('Saved Alert Webhook URL');
                }}
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white"
              >
                Save
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
