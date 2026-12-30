import React, { useEffect, useState } from 'react';
import {
  SlidersHorizontal,
  Globe,
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import { RoleSpec } from '../types';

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

interface GovernancePolicy {
  allowed_key_algorithms: string[];
  require_pqc_only: boolean;
  max_cert_ttl_days: number;
  required_tags: string[];
  session_ttl_hours: number;
}

const DEFAULT_POLICY: GovernancePolicy = {
  allowed_key_algorithms: [],
  require_pqc_only: false,
  max_cert_ttl_days: 0,
  required_tags: [],
  session_ttl_hours: 24,
};

const KNOWN_ALGORITHMS = [
  'ML-KEM-768',
  'ML-KEM-1024',
  'X25519-ML-KEM-768',
  'ML-DSA-65',
  'ML-DSA-87',
  'AES-256-GCM',
  'ChaCha20-Poly1305',
  'ECDSA-P256',
  'ECDSA-P384',
  'Ed25519',
  'RSA-2048',
  'RSA-4096',
  'HMAC-SHA256',
];

export const AdminPage: React.FC = () => {
  const [tab, setTab] = useState<'modules' | 'policies' | 'sso'>('modules');
  const [features, setFeatures] = useState<AdminFeatures>(DEFAULT_FEATURES);
  const [policy, setPolicy] = useState<GovernancePolicy>(DEFAULT_POLICY);
  const [reqTagsInput, setReqTagsInput] = useState('');
  const [roles, setRoles] = useState<RoleSpec[]>([]);
  const [oidcList, setOidcList] = useState<OIDCProviderItem[]>([]);
  const [oidcName, setOidcName] = useState('');
  const [oidcIssuer, setOidcIssuer] = useState('');
  const [oidcClientId, setOidcClientId] = useState('');
  const [oidcClientSecret, setOidcClientSecret] = useState('');
  const [oidcGroup, setOidcGroup] = useState('');
  const [oidcRole, setOidcRole] = useState('secrets-editor');
  const [oidcPatterns, setOidcPatterns] = useState('/projects/*');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [ft, pol, op, r] = await Promise.all([
      api.get<AdminFeatures>('/admin/features').catch(() => DEFAULT_FEATURES),
      api.get<GovernancePolicy>('/admin/policies').catch(() => DEFAULT_POLICY),
      api.get<OIDCProviderItem[]>('/access/oidc/providers').catch(() => []),
      api.get<RoleSpec[]>('/access/roles').catch(() => []),
    ]);
    if (ft) setFeatures({ ...DEFAULT_FEATURES, ...ft });
    if (pol) {
      const merged = { ...DEFAULT_POLICY, ...pol };
      setPolicy(merged);
      setReqTagsInput((merged.required_tags || []).join(', '));
    }
    setOidcList(Array.isArray(op) ? op : []);
    setRoles(Array.isArray(r) ? r : []);
  };

  useEffect(() => {
    load();
  }, []);

  const parsePatterns = (raw: string) =>
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-white">Admin &amp; Platform Settings</h2>
        <p className="text-sm text-slate-400 mt-0.5">
          Global control plane for CryptKeeper modules, security policies, and enterprise OIDC / SSO identity providers
        </p>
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

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'modules', label: 'Modules & Policies', icon: SlidersHorizontal },
          { id: 'policies', label: 'Crypto Policies', icon: ShieldCheck },
          { id: 'sso', label: `OIDC / SSO (${oidcList.length})`, icon: Globe },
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

      {tab === 'modules' && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Global Module &amp; Security Policy Toggles</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Enable or disable CryptKeeper subsystems cluster-wide. Changes apply immediately across all HA pods and are recorded in the encrypted WAL.
            </p>
          </div>
          <div className="divide-y divide-slate-800/80">
            {FEATURE_META.map((item) => {
              const enabled = features[item.key];
              return (
                <div key={item.key} className="py-3.5 flex items-center justify-between gap-4">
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
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold border transition shrink-0 ${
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
      )}

      {tab === 'policies' && (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            setError('');
            try {
              const payload: GovernancePolicy = {
                ...policy,
                required_tags: parsePatterns(reqTagsInput),
              };
              const saved = await api.put<GovernancePolicy>('/admin/policies', payload);
              setPolicy(saved);
              setReqTagsInput((saved.required_tags || []).join(', '));
              setNotice('Saved cluster-wide crypto & compliance governance policy');
            } catch (err) {
              setError(err instanceof Error ? err.message : 'Failed to save governance policy');
            }
          }}
          className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-5"
        >
          <div>
            <h3 className="text-sm font-semibold text-white">Cryptographic &amp; Compliance Guardrails</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Enforced server-side across KMS key creation, PKI certificate issuance, secret namespaces, and JWT session lifetimes.
            </p>
          </div>

          <div className="flex items-center justify-between gap-4 py-3 border-y border-slate-800/80">
            <div>
              <div className="text-xs font-semibold text-white">Require Post-Quantum / Hybrid PQC Algorithms Only</div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Blocks creation or import of classical-only keys (AES, RSA, ECDSA) and enforces NIST FIPS 203/204 or Hybrid X-Wing keys.
              </div>
            </div>
            <button
              type="button"
              onClick={() => setPolicy((p) => ({ ...p, require_pqc_only: !p.require_pqc_only }))}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold border transition shrink-0 ${
                policy.require_pqc_only
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                  : 'bg-slate-800 text-slate-400 border-slate-700'
              }`}
            >
              {policy.require_pqc_only ? 'PQC-Only Enforced' : 'Off'}
            </button>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-semibold text-white">
              Allowed Key Algorithms <span className="text-slate-400 font-normal">(leave all unselected to permit all supported algorithms)</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {KNOWN_ALGORITHMS.map((alg) => {
                const selected = policy.allowed_key_algorithms.includes(alg);
                return (
                  <button
                    key={alg}
                    type="button"
                    onClick={() =>
                      setPolicy((p) => ({
                        ...p,
                        allowed_key_algorithms: selected
                          ? p.allowed_key_algorithms.filter((a) => a !== alg)
                          : [...p.allowed_key_algorithms, alg],
                      }))
                    }
                    className={`px-2.5 py-1 rounded-lg text-[11px] font-mono border transition ${
                      selected
                        ? 'bg-indigo-600/20 text-indigo-300 border-indigo-500/40'
                        : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    {alg}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Max Certificate TTL (days)</label>
              <input
                type="number"
                min={0}
                max={3650}
                value={policy.max_cert_ttl_days}
                onChange={(e) => setPolicy((p) => ({ ...p, max_cert_ttl_days: Number(e.target.value) }))}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              />
              <p className="text-[11px] text-slate-500 mt-1">0 = unlimited. Recommended: 90 or 365 days.</p>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">JWT Session TTL (hours)</label>
              <input
                type="number"
                min={1}
                max={720}
                value={policy.session_ttl_hours}
                onChange={(e) => setPolicy((p) => ({ ...p, session_ttl_hours: Number(e.target.value) }))}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              />
              <p className="text-[11px] text-slate-500 mt-1">Applies to UI &amp; CLI login tokens (1–720h).</p>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Required Enterprise Tags</label>
              <input
                value={reqTagsInput}
                onChange={(e) => setReqTagsInput(e.target.value)}
                placeholder="owner, app, env"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
              />
              <p className="text-[11px] text-slate-500 mt-1">Comma-separated keys required on new KMS keys, certs &amp; namespaces.</p>
            </div>
          </div>

          <div className="flex justify-end">
            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">
              Save Governance Policy
            </button>
          </div>
        </form>
      )}

      {tab === 'sso' && (
        <div className="space-y-5">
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
                setNotice('Configured OIDC / SSO Provider — login button now active on Sign In screen and CLI browser login!');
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
    </div>
  );
};
