import React, { useEffect, useState } from 'react';
import {
  Database,
  Plus,
  CheckCircle2,
  AlertCircle,
  Trash2,
  Cpu,
  Cloud,
  Server,
  Zap,
  Building2,
  Activity,
  Pencil,
} from 'lucide-react';
import { api } from '../api';
import { BackendInfo, BackendTypeSpec, TenantItem } from '../types';

export const BackendsPage: React.FC = () => {
  const [backends, setBackends] = useState<BackendInfo[]>([]);
  const [catalog, setCatalog] = useState<BackendTypeSpec[]>([]);
  const [tenants, setTenants] = useState<TenantItem[]>([]);
  const [showAdd, setShowAdd] = useState(false);
  const [showTenantForm, setShowTenantForm] = useState(false);

  // New / Edit backend form
  const [editingId, setEditingId] = useState<string | null>(null);
  const [selectedType, setSelectedType] = useState('aws-kms');
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [tenantId, setTenantId] = useState('default');
  const [cfgValues, setCfgValues] = useState<Record<string, string>>({});

  // New tenant form
  const [tenantName, setTenantName] = useState('');
  const [tenantDesc, setTenantDesc] = useState('');
  const [tenantBackend, setTenantBackend] = useState('postgres');

  // Health test feedback
  const [healthResults, setHealthResults] = useState<Record<string, { ok: boolean; msg: string }>>({});
  const [testingId, setTestingId] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [b, c, t] = await Promise.all([
      api.get<BackendInfo[]>('/kms/backends').catch(() => []),
      api.get<BackendTypeSpec[]>('/kms/backends/catalog').catch(() => []),
      api.get<TenantItem[]>('/tenants').catch(() => []),
    ]);
    setBackends(Array.isArray(b) ? b : []);
    setCatalog(Array.isArray(c) ? c : []);
    setTenants(Array.isArray(t) ? t : []);
  };

  useEffect(() => {
    load();
  }, []);

  const currentSpec = catalog.find((s) => s.type === selectedType);

  const openCreateForm = () => {
    setEditingId(null);
    setSelectedType('aws-kms');
    setName('');
    setDesc('');
    setTenantId('default');
    setCfgValues({});
    setShowAdd(true);
  };

  const openEditForm = (b: BackendInfo) => {
    setEditingId(b.id);
    setSelectedType(b.type);
    setName(b.name);
    setDesc(b.description || '');
    setTenantId(b.tenant_id || 'default');
    setCfgValues({ ...(b.public_config || {}) });
    setShowAdd(true);
    setError('');
    setNotice('');
  };

  const handleSaveBackend = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      if (editingId) {
        const updated = await api.put<BackendInfo>(`/kms/backends/${editingId}`, {
          name,
          description: desc,
          tenant_id: tenantId,
          config: cfgValues,
        });
        setEditingId(null);
        setName('');
        setDesc('');
        setCfgValues({});
        setShowAdd(false);
        setNotice(`Updated ${updated.type} backend "${updated.name}"`);
      } else {
        const created = await api.post<BackendInfo>('/kms/backends', {
          name,
          type: selectedType,
          description: desc,
          tenant_id: tenantId,
          config: cfgValues,
        });
        setName('');
        setDesc('');
        setCfgValues({});
        setShowAdd(false);
        setNotice(`Registered ${created.type} backend "${created.name}" (credentials AES-256-GCM encrypted at rest)`);
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save backend');
    }
  };

  const handleTest = async (id: string) => {
    setTestingId(id);
    try {
      const res = await api.post<{ healthy: boolean; message: string }>(`/kms/backends/${id}/test`);
      setHealthResults((prev) => ({
        ...prev,
        [id]: { ok: res.healthy, msg: res.message },
      }));
    } catch (err) {
      setHealthResults((prev) => ({
        ...prev,
        [id]: { ok: false, msg: err instanceof Error ? err.message : 'Health check failed' },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleDelete = async (id: string) => {
    setError('');
    try {
      await api.del(`/kms/backends/${id}`);
      setNotice('Removed backend');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete backend');
    }
  };

  const handleCreateTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.post('/tenants', {
        name: tenantName,
        description: tenantDesc,
        default_backend_id: tenantBackend,
      });
      setTenantName('');
      setTenantDesc('');
      setShowTenantForm(false);
      setNotice(`Created KMaaS tenant "${tenantName}"`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create tenant');
    }
  };

  const iconForType = (typ: string) => {
    if (typ === 'memory') return <Zap className="w-4 h-4 text-amber-400" />;
    if (typ === 'postgres') return <Database className="w-4 h-4 text-indigo-400" />;
    if (typ === 'softhsm' || typ === 'azure-hsm') return <Server className="w-4 h-4 text-emerald-400" />;
    return <Cloud className="w-4 h-4 text-cyan-400" />;
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Key Storage Backends &amp; Multi-Tenancy</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Pluggable roots of trust: PostgreSQL, In-Memory, SoftHSM/PKCS#11, AWS KMS, Azure Key Vault / Managed HSM &amp; GCP KMS
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => setShowTenantForm((v) => !v)}
            className="px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-2"
          >
            <Building2 className="w-4 h-4 text-indigo-400" /> New Tenant
          </button>
          <button
            onClick={() => (showAdd ? setShowAdd(false) : openCreateForm())}
            className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-2"
          >
            <Plus className="w-4 h-4" /> Add Storage Backend
          </button>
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

      {/* Add / Edit Backend Form */}
      {showAdd && (
        <form
          onSubmit={handleSaveBackend}
          className="bg-slate-900 border border-indigo-500/30 rounded-2xl p-6 space-y-5 shadow-xl"
        >
          <h3 className="text-base font-semibold text-white">
            {editingId ? `Edit Backend: ${name}` : 'Connect Key Storage / HSM / Cloud KMS Backend'}
          </h3>

          {!editingId && (
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2">
              {catalog.map((spec) => (
                <button
                  key={spec.type}
                  type="button"
                  onClick={() => {
                    setSelectedType(spec.type);
                    setCfgValues({});
                  }}
                  className={`p-2.5 rounded-xl border text-left transition ${
                    selectedType === spec.type
                      ? 'bg-indigo-600/20 border-indigo-500 text-white'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center gap-1.5 mb-1">
                    {iconForType(spec.type)}
                    <span className="text-[11px] font-semibold uppercase">{spec.category}</span>
                  </div>
                  <div className="text-xs font-medium leading-tight">{spec.display_name}</div>
                </button>
              ))}
            </div>
          )}

          {currentSpec && (
            <p className="text-xs text-slate-400 bg-slate-950/70 border border-slate-800 rounded-lg p-3">
              {currentSpec.description} — <span className="text-purple-300">{currentSpec.capabilities.notes}</span>
            </p>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Backend Name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="prod-aws-kms-us-east"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Tenant</label>
              <select
                value={tenantId}
                onChange={(e) => setTenantId(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              >
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Description</label>
              <input
                type="text"
                value={desc}
                onChange={(e) => setDesc(e.target.value)}
                placeholder="Root of trust for production keys"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              />
            </div>
          </div>

          {currentSpec?.fields && currentSpec.fields.length > 0 && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-800">
              {currentSpec.fields.map((f) => (
                <div key={f.key}>
                  <label className="block text-xs text-slate-400 mb-1">
                    {f.label} {f.required && <span className="text-red-400">*</span>}
                  </label>
                  <input
                    type={f.secret ? 'password' : 'text'}
                    required={f.required && !(editingId && f.secret)}
                    placeholder={editingId && f.secret ? 'Leave blank to keep existing secret' : f.placeholder}
                    value={cfgValues[f.key] || ''}
                    onChange={(e) =>
                      setCfgValues((prev) => ({ ...prev, [f.key]: e.target.value }))
                    }
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
                  />
                </div>
              ))}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setShowAdd(false);
                setEditingId(null);
              }}
              className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 text-sm"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-medium"
            >
              {editingId ? 'Save Changes' : 'Save & Register Backend'}
            </button>
          </div>
        </form>
      )}

      {/* Create Tenant Form */}
      {showTenantForm && (
        <form
          onSubmit={handleCreateTenant}
          className="bg-slate-900 border border-indigo-500/30 rounded-2xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4"
        >
          <div>
            <label className="block text-xs text-slate-400 mb-1">Tenant Name</label>
            <input
              type="text"
              required
              value={tenantName}
              onChange={(e) => setTenantName(e.target.value)}
              placeholder="Payments Engineering"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Default Key Backend</label>
            <select
              value={tenantBackend}
              onChange={(e) => setTenantBackend(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
            >
              {backends.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.name} ({b.type})
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-end gap-2">
            <input
              type="text"
              value={tenantDesc}
              onChange={(e) => setTenantDesc(e.target.value)}
              placeholder="Description"
              className="flex-1 px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
            />
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium text-white"
            >
              Create
            </button>
          </div>
        </form>
      )}

      {/* Active Backends Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {backends.map((b) => {
          const hr = healthResults[b.id];
          return (
            <div
              key={b.id}
              className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 flex flex-col justify-between gap-4"
            >
              <div>
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="w-9 h-9 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center">
                      {iconForType(b.type)}
                    </div>
                    <div>
                      <div className="text-sm font-semibold text-white">{b.name}</div>
                      <div className="text-xs font-mono text-slate-400">{b.type}</div>
                    </div>
                  </div>
                  {b.is_default && (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                      DEFAULT
                    </span>
                  )}
                </div>

                <p className="text-xs text-slate-400 mt-3">{b.description || b.capabilities.notes}</p>

                <div className="flex flex-wrap gap-1.5 mt-3">
                  {b.capabilities.post_quantum && (
                    <span className="px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-medium flex items-center gap-1">
                      <Cpu className="w-2.5 h-2.5" /> PQC Ready
                    </span>
                  )}
                  {b.capabilities.hardware_backed && (
                    <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px] font-medium">
                      HSM / Cloud Root
                    </span>
                  )}
                  {b.capabilities.ephemeral && (
                    <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[10px] font-medium">
                      RAM-Only
                    </span>
                  )}
                </div>

                {hr && (
                  <div
                    className={`mt-3 p-2 rounded-lg text-xs border ${
                      hr.ok
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                        : 'bg-red-500/10 border-red-500/30 text-red-300'
                    }`}
                  >
                    {hr.ok ? '✓ ' : '✗ '}
                    {hr.msg}
                  </div>
                )}
              </div>

              <div className="flex items-center justify-between pt-3 border-t border-slate-800/80">
                <button
                  onClick={() => handleTest(b.id)}
                  disabled={testingId === b.id}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 flex items-center gap-1.5"
                >
                  <Activity className="w-3.5 h-3.5" />
                  {testingId === b.id ? 'Testing...' : 'Test Health'}
                </button>
                {!b.built_in && (
                  <div className="flex items-center gap-1">
                    <button
                      onClick={() => openEditForm(b)}
                      title="Edit backend"
                      className="p-1.5 rounded-lg text-slate-400 hover:text-indigo-400 hover:bg-indigo-500/10"
                    >
                      <Pencil className="w-4 h-4" />
                    </button>
                    <button
                      onClick={() => handleDelete(b.id)}
                      title="Delete backend"
                      className="p-1.5 rounded-lg text-slate-500 hover:text-red-400 hover:bg-red-500/10"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Tenants Summary */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
          <Building2 className="w-4 h-4 text-indigo-400" />
          KMaaS Tenants ({tenants.length})
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {tenants.map((t) => (
            <div key={t.id} className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
              <div className="text-sm font-medium text-white">{t.name}</div>
              <div className="text-xs text-slate-400 mt-0.5">{t.description || 'Isolated key namespace'}</div>
              <div className="text-[11px] font-mono text-indigo-400 mt-2">
                default backend: {t.default_backend_id}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
