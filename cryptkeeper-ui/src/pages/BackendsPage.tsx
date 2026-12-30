import React, { useEffect, useMemo, useState } from 'react';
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
  Search,
  Layers,
  ShieldCheck,
  Lock,
  ArrowRight,
  Eye,
  EyeOff,
  Copy,
  ChevronDown,
  ChevronRight,
  KeyRound,
  LayoutGrid,
  RefreshCw,
} from 'lucide-react';
import { api } from '../api';
import { copyToClipboard } from '../utils/clipboard';
import { BackendConfigField, BackendInfo, BackendTypeSpec, TenantItem } from '../types';
import { SectionRail } from '../components/SectionRail';
import { SlideOverDrawer } from '../components/SlideOverDrawer';
import { TablePagination } from '../components/TablePagination';

type BackendsTab = 'overview' | 'backends' | 'tenants' | 'catalog';

const AWS_REGIONS = [
  'us-east-1',
  'us-east-2',
  'us-west-1',
  'us-west-2',
  'eu-west-1',
  'eu-central-1',
  'ap-southeast-1',
  'ap-northeast-1',
];

function categoryForType(typ: string): 'Local' | 'HSM' | 'Cloud KMS' {
  if (typ === 'postgres' || typ === 'memory') return 'Local';
  if (typ === 'softhsm' || typ === 'azure-hsm') return 'HSM';
  return 'Cloud KMS';
}

function labelForType(typ: string): string {
  switch (typ) {
    case 'postgres':
      return 'PostgreSQL';
    case 'memory':
      return 'In-Memory';
    case 'softhsm':
      return 'SoftHSM2 / PKCS#11';
    case 'aws-kms':
      return 'AWS KMS';
    case 'azure-kms':
      return 'Azure Key Vault';
    case 'azure-hsm':
      return 'Azure Managed HSM';
    case 'gcp-kms':
      return 'Google Cloud KMS';
    default:
      return typ;
  }
}

export const BackendsPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<BackendsTab>('overview');
  const [backends, setBackends] = useState<BackendInfo[]>([]);
  const [catalog, setCatalog] = useState<BackendTypeSpec[]>([]);
  const [tenants, setTenants] = useState<TenantItem[]>([]);
  const [loading, setLoading] = useState(true);

  // Filters & Pagination
  const [backendSearch, setBackendSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | 'Local' | 'Cloud KMS' | 'HSM'>('all');
  const [tenantFilter, setTenantFilter] = useState<string>('all');
  const [backendPage, setBackendPage] = useState(1);
  const [backendPageSize, setBackendPageSize] = useState(10);
  const [tenantSearch, setTenantSearch] = useState('');

  // Inspector Drawer
  const [selectedBackend, setSelectedBackend] = useState<BackendInfo | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  // Connect / Edit Backend Drawer
  const [backendDrawerOpen, setBackendDrawerOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [selectedType, setSelectedType] = useState('aws-kms');
  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [tenantId, setTenantId] = useState('default');
  const [cfgValues, setCfgValues] = useState<Record<string, string>>({});
  const [awsAuthMode, setAwsAuthMode] = useState<'profile' | 'static'>('profile');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, boolean>>({});
  const [savingBackend, setSavingBackend] = useState(false);

  // Create Tenant Drawer
  const [tenantDrawerOpen, setTenantDrawerOpen] = useState(false);
  const [tenantName, setTenantName] = useState('');
  const [tenantDesc, setTenantDesc] = useState('');
  const [tenantBackend, setTenantBackend] = useState('postgres');
  const [savingTenant, setSavingTenant] = useState(false);

  // Health test & feedback
  const [healthResults, setHealthResults] = useState<Record<string, { ok: boolean; msg: string }>>({});
  const [testingId, setTestingId] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    setLoading(true);
    try {
      const [b, c, t] = await Promise.all([
        api.get<BackendInfo[]>('/kms/backends').catch(() => []),
        api.get<BackendTypeSpec[]>('/kms/backends/catalog').catch(() => []),
        api.get<TenantItem[]>('/tenants').catch(() => []),
      ]);
      const bList = Array.isArray(b) ? b : [];
      setBackends(bList);
      setCatalog(Array.isArray(c) ? c : []);
      setTenants(Array.isArray(t) ? t : []);
      setSelectedBackend((prev) => (prev ? bList.find((x) => x.id === prev.id) || null : null));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const currentSpec = useMemo(
    () => catalog.find((s) => s.type === selectedType),
    [catalog, selectedType]
  );

  const tenantMap = useMemo(() => {
    const m: Record<string, TenantItem> = {};
    tenants.forEach((t) => {
      m[t.id] = t;
    });
    return m;
  }, [tenants]);

  const backendMap = useMemo(() => {
    const m: Record<string, BackendInfo> = {};
    backends.forEach((b) => {
      m[b.id] = b;
    });
    return m;
  }, [backends]);

  const filteredBackends = useMemo(() => {
    const q = backendSearch.trim().toLowerCase();
    return backends.filter((b) => {
      if (categoryFilter !== 'all' && categoryForType(b.type) !== categoryFilter) return false;
      if (tenantFilter !== 'all' && (b.tenant_id || 'default') !== tenantFilter) return false;
      if (q) {
        const hay = `${b.name} ${b.type} ${labelForType(b.type)} ${b.description || ''} ${
          tenantMap[b.tenant_id]?.name || b.tenant_id
        }`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [backends, backendSearch, categoryFilter, tenantFilter, tenantMap]);

  const pagedBackends = useMemo(() => {
    const start = (backendPage - 1) * backendPageSize;
    return filteredBackends.slice(start, start + backendPageSize);
  }, [filteredBackends, backendPage, backendPageSize]);

  const filteredTenants = useMemo(() => {
    const q = tenantSearch.trim().toLowerCase();
    return tenants.filter((t) => {
      if (!q) return true;
      return `${t.name} ${t.id} ${t.description || ''} ${t.default_backend_id}`
        .toLowerCase()
        .includes(q);
    });
  }, [tenants, tenantSearch]);

  const stats = useMemo(() => {
    const hardwareOrCloud = backends.filter(
      (b) => b.capabilities.hardware_backed || b.capabilities.cloud_external
    ).length;
    const cmkCapable = backends.filter((b) => b.capabilities.supports_provisioning).length;
    const healthyCount = backends.filter((b) => {
      const hr = healthResults[b.id];
      return hr ? hr.ok : b.healthy;
    }).length;
    return {
      total: backends.length,
      hardwareOrCloud,
      cmkCapable,
      tenants: tenants.length,
      healthyCount,
    };
  }, [backends, tenants, healthResults]);

  const iconForType = (typ: string, cls = 'w-4 h-4') => {
    if (typ === 'memory') return <Zap className={`${cls} text-amber-400`} />;
    if (typ === 'postgres') return <Database className={`${cls} text-indigo-400`} />;
    if (typ === 'softhsm' || typ === 'azure-hsm') return <Server className={`${cls} text-emerald-400`} />;
    return <Cloud className={`${cls} text-cyan-400`} />;
  };

  const openCreateBackend = (presetType = 'aws-kms') => {
    setEditingId(null);
    setSelectedType(presetType);
    setName('');
    setDesc('');
    setTenantId(tenants[0]?.id || 'default');
    setCfgValues(presetType === 'aws-kms' ? { region: 'us-east-1', pending_window_days: '7' } : {});
    setAwsAuthMode('profile');
    setShowAdvanced(false);
    setRevealedSecrets({});
    setError('');
    setBackendDrawerOpen(true);
  };

  const openEditBackend = (b: BackendInfo) => {
    setEditingId(b.id);
    setSelectedType(b.type);
    setName(b.name);
    setDesc(b.description || '');
    setTenantId(b.tenant_id || 'default');
    const pub = { ...(b.public_config || {}) };
    setCfgValues(pub);
    setAwsAuthMode(pub.access_key_id && !pub.aws_profile ? 'static' : 'profile');
    setShowAdvanced(Boolean(pub.endpoint || pub.default_key_policy || pub.key_id));
    setRevealedSecrets({});
    setError('');
    setSelectedBackend(null);
    setBackendDrawerOpen(true);
  };

  const openCreateTenant = () => {
    setTenantName('');
    setTenantDesc('');
    setTenantBackend(backends.find((b) => b.is_default)?.id || 'postgres');
    setError('');
    setTenantDrawerOpen(true);
  };

  const handleSaveBackend = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setSavingBackend(true);
    try {
      const cleanedCfg: Record<string, string> = {};
      Object.entries(cfgValues).forEach(([k, v]) => {
        if (selectedType === 'aws-kms') {
          if (awsAuthMode === 'profile' && (k === 'access_key_id' || k === 'secret_access_key' || k === 'session_token')) {
            return;
          }
          if (awsAuthMode === 'static' && k === 'aws_profile') {
            return;
          }
        }
        if (v !== undefined && v.trim() !== '') {
          cleanedCfg[k] = v.trim();
        }
      });

      if (editingId) {
        const updated = await api.put<BackendInfo>(`/kms/backends/${editingId}`, {
          name: name.trim(),
          description: desc.trim(),
          tenant_id: tenantId,
          config: cleanedCfg,
        });
        setBackendDrawerOpen(false);
        setEditingId(null);
        setNotice(`Updated ${labelForType(updated.type)} backend "${updated.name}"`);
      } else {
        const created = await api.post<BackendInfo>('/kms/backends', {
          name: name.trim(),
          type: selectedType,
          description: desc.trim(),
          tenant_id: tenantId,
          config: cleanedCfg,
        });
        setBackendDrawerOpen(false);
        setActiveTab('backends');
        setNotice(
          `Registered ${labelForType(created.type)} backend "${created.name}" — credentials encrypted at rest with AES-256-GCM.`
        );
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save backend');
    } finally {
      setSavingBackend(false);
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
      setConfirmDeleteId(null);
      setSelectedBackend(null);
      setNotice('Removed storage backend');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete backend');
    }
  };

  const handleCreateTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setSavingTenant(true);
    try {
      const created = await api.post<TenantItem>('/tenants', {
        name: tenantName.trim(),
        description: tenantDesc.trim(),
        default_backend_id: tenantBackend,
      });
      setTenantDrawerOpen(false);
      setActiveTab('tenants');
      setNotice(`Created KMaaS tenant "${created.name}"`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create tenant');
    } finally {
      setSavingTenant(false);
    }
  };

  const copyText = async (text: string, label: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setNotice(`Copied ${label} to clipboard`);
    } else {
      setError(`Could not copy ${label} — please copy manually`);
    }
  };

  const renderFieldInput = (f: BackendConfigField, opts?: { multiline?: boolean; datalistId?: string; help?: string }) => {
    const isSecret = f.secret;
    const revealed = !!revealedSecrets[f.key];
    const isRequired = f.required && !(editingId && isSecret);
    const value = cfgValues[f.key] || '';

    return (
      <div key={f.key} className="space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <label className="block text-xs font-medium text-slate-300">
            {f.label}
            {isRequired && <span className="text-red-400 ml-0.5">*</span>}
          </label>
          {editingId && isSecret && (
            <span className="text-[10px] text-slate-500">Leave blank to keep existing</span>
          )}
        </div>
        {opts?.multiline ? (
          <textarea
            rows={4}
            required={isRequired}
            placeholder={f.placeholder}
            value={value}
            onChange={(e) => setCfgValues((prev) => ({ ...prev, [f.key]: e.target.value }))}
            className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-xs font-mono text-white outline-none transition"
          />
        ) : (
          <div className="relative">
            <input
              type={isSecret && !revealed ? 'password' : 'text'}
              list={opts?.datalistId}
              required={isRequired}
              placeholder={editingId && isSecret ? '•••••••• (unchanged)' : f.placeholder}
              value={value}
              onChange={(e) => setCfgValues((prev) => ({ ...prev, [f.key]: e.target.value }))}
              className={`w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none transition ${
                isSecret ? 'pr-9 font-mono' : ''
              }`}
            />
            {isSecret && (
              <button
                type="button"
                onClick={() => setRevealedSecrets((prev) => ({ ...prev, [f.key]: !prev[f.key] }))}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
                title={revealed ? 'Hide value' : 'Reveal value'}
              >
                {revealed ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            )}
          </div>
        )}
        {opts?.help && <p className="text-[11px] text-slate-500 leading-relaxed">{opts.help}</p>}
      </div>
    );
  };

  const renderProviderConfigSections = () => {
    const fields = currentSpec?.fields || [];
    if (fields.length === 0) {
      return (
        <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-xs text-slate-400">
          This local backend requires no external credentials. Keys are envelope-encrypted under CryptKeeper&apos;s cluster barrier key.
        </div>
      );
    }

    const byKey = Object.fromEntries(fields.map((f) => [f.key, f]));

    if (selectedType === 'aws-kms') {
      return (
        <div className="space-y-5">
          {/* Connection */}
          <div className="space-y-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              AWS Connection
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              {byKey.region &&
                renderFieldInput(byKey.region, {
                  datalistId: 'aws-regions-list',
                  help: 'Region where CMKs are provisioned and KEK wrapping calls are signed.',
                })}
              {byKey.pending_window_days &&
                renderFieldInput(byKey.pending_window_days, {
                  help: 'AWS KMS ScheduleKeyDeletion waiting period (7–30 days).',
                })}
            </div>
            <datalist id="aws-regions-list">
              {AWS_REGIONS.map((r) => (
                <option key={r} value={r} />
              ))}
            </datalist>
          </div>

          {/* Authentication */}
          <div className="space-y-3 pt-4 border-t border-slate-800/80">
            <div className="flex items-center justify-between gap-2">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                IAM Authentication
              </div>
              <div className="inline-flex rounded-lg bg-slate-950 border border-slate-800 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setAwsAuthMode('profile')}
                  className={`px-2.5 py-1 rounded-md transition ${
                    awsAuthMode === 'profile'
                      ? 'bg-indigo-600 text-white font-medium'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  IAM Role / Profile
                </button>
                <button
                  type="button"
                  onClick={() => setAwsAuthMode('static')}
                  className={`px-2.5 py-1 rounded-md transition ${
                    awsAuthMode === 'static'
                      ? 'bg-indigo-600 text-white font-medium'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Static Keys
                </button>
              </div>
            </div>

            {awsAuthMode === 'profile' ? (
              <div className="space-y-2">
                {byKey.aws_profile &&
                  renderFieldInput(
                    { ...byKey.aws_profile, label: 'AWS CLI Profile (Optional)' },
                    {
                      help: 'Leave empty to use pod IRSA / EC2 Instance Role or AWS_* environment variables.',
                    }
                  )}
              </div>
            ) : (
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  {byKey.access_key_id &&
                    renderFieldInput({ ...byKey.access_key_id, label: 'Access Key ID' })}
                  {byKey.secret_access_key &&
                    renderFieldInput({ ...byKey.secret_access_key, label: 'Secret Access Key' })}
                </div>
                {byKey.session_token &&
                  renderFieldInput(
                    { ...byKey.session_token, label: 'STS Session Token (Optional)' },
                    { help: 'Required only for temporary assumed-role STS credentials.' }
                  )}
              </div>
            )}
          </div>

          {/* CMK Provisioning & Advanced */}
          <div className="pt-4 border-t border-slate-800/80">
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-white"
            >
              {showAdvanced ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              CMK Policy, Root KEK &amp; Custom Endpoint
            </button>
            {showAdvanced && (
              <div className="mt-3.5 space-y-3.5">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  {byKey.key_id &&
                    renderFieldInput(
                      { ...byKey.key_id, label: 'Root KEK ARN / Alias (Optional)' },
                      { help: 'Used when wrapping CryptKeeper local KEKs via AWS KMS.' }
                    )}
                  {byKey.endpoint &&
                    renderFieldInput(
                      { ...byKey.endpoint, label: 'Custom Endpoint (Optional)' },
                      { help: 'Override for LocalStack, VPC endpoints, or GovCloud.' }
                    )}
                </div>
                {byKey.default_key_policy &&
                  renderFieldInput(
                    { ...byKey.default_key_policy, label: 'Default CMK Key Policy JSON (Optional)' },
                    {
                      multiline: true,
                      help: 'Applied automatically to newly provisioned AWS KMS Customer Managed Keys.',
                    }
                  )}
              </div>
            )}
          </div>
        </div>
      );
    }

    if (selectedType === 'azure-kms' || selectedType === 'azure-hsm') {
      return (
        <div className="space-y-5">
          <div className="space-y-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {selectedType === 'azure-hsm' ? 'Managed HSM Endpoint' : 'Key Vault Endpoint'}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              {byKey.vault_url && renderFieldInput(byKey.vault_url)}
              {byKey.key_name &&
                renderFieldInput(byKey.key_name, {
                  help: 'Optional for native CMK provisioning mode.',
                })}
            </div>
          </div>
          <div className="space-y-3 pt-4 border-t border-slate-800/80">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Microsoft Entra ID Service Principal
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              {byKey.tenant_id && renderFieldInput(byKey.tenant_id)}
              {byKey.client_id && renderFieldInput(byKey.client_id)}
            </div>
            {byKey.client_secret && renderFieldInput(byKey.client_secret)}
          </div>
        </div>
      );
    }

    if (selectedType === 'softhsm') {
      return (
        <div className="space-y-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            PKCS#11 Module &amp; HSM Partition
          </div>
          {byKey.module_path &&
            renderFieldInput(byKey.module_path, {
              help: 'Absolute path to the PKCS#11 shared library inside the CryptKeeper container or host.',
            })}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            {byKey.token_label && renderFieldInput(byKey.token_label)}
            {byKey.pin && renderFieldInput(byKey.pin)}
          </div>
          {byKey.key_label &&
            renderFieldInput(byKey.key_label, {
              help: 'AES or RSA wrapping key label stored inside the HSM token.',
            })}
        </div>
      );
    }

    if (selectedType === 'gcp-kms') {
      return (
        <div className="space-y-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Google Cloud KMS Configuration
          </div>
          {byKey.key_resource && renderFieldInput(byKey.key_resource)}
          {byKey.access_token && renderFieldInput(byKey.access_token)}
          {byKey.endpoint && renderFieldInput(byKey.endpoint)}
        </div>
      );
    }

    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
        {fields.map((f) => renderFieldInput(f))}
      </div>
    );
  };

  const navGroups = [
    {
      label: 'Storage & Roots',
      items: [
        { id: 'overview', label: 'Overview', icon: LayoutGrid },
        { id: 'backends', label: 'Storage Backends', icon: Database, count: backends.length },
      ],
    },
    {
      label: 'Isolation & Catalog',
      items: [
        { id: 'tenants', label: 'Tenants', icon: Building2, count: tenants.length },
        { id: 'catalog', label: 'Provider Catalog', icon: Layers, count: catalog.length },
      ],
    },
  ];

  const groupedCatalog = useMemo(() => {
    const groups: Record<string, BackendTypeSpec[]> = {
      'Cloud KMS': [],
      HSM: [],
      Local: [],
    };
    catalog.forEach((s) => {
      if (!groups[s.category]) groups[s.category] = [];
      groups[s.category].push(s);
    });
    return groups;
  }, [catalog]);

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Key Storage Backends &amp; Multi-Tenancy</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Configure pluggable roots of trust, Cloud KMS CMK provisioners, HSM partitions, and isolated tenant namespaces.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={openCreateTenant}
            className="px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-2 transition"
          >
            <Building2 className="w-3.5 h-3.5 text-indigo-400" /> New Tenant
          </button>
          <button
            onClick={() => openCreateBackend('aws-kms')}
            className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-2 transition"
          >
            <Plus className="w-3.5 h-3.5" /> Add Backend
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" /> {notice}
          </span>
          <button onClick={() => setNotice('')} className="text-xs opacity-70 hover:opacity-100">
            Dismiss
          </button>
        </div>
      )}
      {error && (
        <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" /> {error}
          </span>
          <button onClick={() => setError('')} className="text-xs opacity-70 hover:opacity-100">
            Dismiss
          </button>
        </div>
      )}

      <SectionRail
        groups={navGroups}
        activeId={activeTab}
        onSelect={(id) => {
          setActiveTab(id as BackendsTab);
          setConfirmDeleteId(null);
        }}
      >
        {/* ==================== OVERVIEW ==================== */}
        {activeTab === 'overview' && (
          <div className="space-y-5">
            {/* KPI Strip */}
            <div className="grid grid-cols-2 xl:grid-cols-4 gap-3.5">
              <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Configured Backends
                </div>
                <div className="text-2xl font-semibold text-white mt-1 tabular-nums">{stats.total}</div>
                <div className="text-[11px] text-slate-500 mt-1">
                  {stats.healthyCount} of {stats.total} healthy
                </div>
              </div>
              <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Cloud KMS &amp; HSM Roots
                </div>
                <div className="text-2xl font-semibold text-white mt-1 tabular-nums">
                  {stats.hardwareOrCloud}
                </div>
                <div className="text-[11px] text-slate-500 mt-1">
                  {stats.cmkCapable} CMK / BYOK capable
                </div>
              </div>
              <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  KMaaS Tenants
                </div>
                <div className="text-2xl font-semibold text-white mt-1 tabular-nums">{stats.tenants}</div>
                <div className="text-[11px] text-slate-500 mt-1">Isolated key namespaces</div>
              </div>
              <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4">
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Credential Protection
                </div>
                <div className="text-base font-semibold text-emerald-400 mt-1.5 flex items-center gap-1.5">
                  <Lock className="w-4 h-4" /> AES-256-GCM
                </div>
                <div className="text-[11px] text-slate-500 mt-1">Cluster-synced via Postgres</div>
              </div>
            </div>

            {/* Architecture & Custody Models */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-white">Key Custody &amp; Root-of-Trust Models</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Every tenant maps to a default storage backend, and individual keys can target any registered backend at creation time.
                </p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
                <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-white">
                    <Database className="w-4 h-4 text-indigo-400" /> 1. Local Envelope Storage
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    <strong>PostgreSQL</strong> (durable + hash-chained WAL) and <strong>In-Memory</strong> (zero-disk ephemeral RAM) protect classical and Post-Quantum keys under CryptKeeper&apos;s Shamir-sealed barrier.
                  </p>
                </div>
                <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-white">
                    <Server className="w-4 h-4 text-emerald-400" /> 2. HSM KEK Wrapping
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    <strong>SoftHSM2 / PKCS#11</strong> and <strong>Azure Managed HSM</strong> wrap Key Encryption Keys (KEKs) inside FIPS-validated hardware while letting CryptKeeper serve ML-KEM &amp; ML-DSA keys.
                  </p>
                </div>
                <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-white">
                    <Cloud className="w-4 h-4 text-cyan-400" /> 3. Cloud CMK &amp; BYOK
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    <strong>AWS KMS</strong> &amp; <strong>Azure Key Vault</strong> natively provision Customer Managed Keys (returning ARNs / Key URLs for S3 SSE-KMS &amp; Azure Storage) with full KMIP lifecycle &amp; BYOK kill-switch.
                  </p>
                </div>
              </div>
            </div>

            {/* Quick Actions */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
              <button
                onClick={() => openCreateBackend('aws-kms')}
                className="text-left p-4 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 transition group"
              >
                <div className="flex items-center justify-between">
                  <span className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center">
                    <Cloud className="w-4 h-4 text-cyan-400" />
                  </span>
                  <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-indigo-400 transition" />
                </div>
                <div className="text-sm font-semibold text-white mt-3">Connect Cloud KMS</div>
                <div className="text-xs text-slate-400 mt-0.5">
                  Register AWS KMS, Azure Key Vault, or GCP KMS for CMK provisioning &amp; KEK wrapping.
                </div>
              </button>

              <button
                onClick={openCreateTenant}
                className="text-left p-4 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 transition group"
              >
                <div className="flex items-center justify-between">
                  <span className="w-8 h-8 rounded-lg bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center">
                    <Building2 className="w-4 h-4 text-indigo-400" />
                  </span>
                  <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-indigo-400 transition" />
                </div>
                <div className="text-sm font-semibold text-white mt-3">Create Tenant Namespace</div>
                <div className="text-xs text-slate-400 mt-0.5">
                  Isolate business units or environments with dedicated default storage backends.
                </div>
              </button>

              <button
                onClick={() => setActiveTab('backends')}
                className="text-left p-4 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 transition group"
              >
                <div className="flex items-center justify-between">
                  <span className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center">
                    <Activity className="w-4 h-4 text-emerald-400" />
                  </span>
                  <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-indigo-400 transition" />
                </div>
                <div className="text-sm font-semibold text-white mt-3">Inspect &amp; Test Backends</div>
                <div className="text-xs text-slate-400 mt-0.5">
                  Run live connectivity checks, inspect public config, and manage credentials.
                </div>
              </button>
            </div>
          </div>
        )}

        {/* ==================== STORAGE BACKENDS TABLE ==================== */}
        {activeTab === 'backends' && (
          <div className="space-y-4">
            {/* Toolbar */}
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative flex-1 min-w-[220px]">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={backendSearch}
                  onChange={(e) => {
                    setBackendSearch(e.target.value);
                    setBackendPage(1);
                  }}
                  placeholder="Search backends by name, provider, or tenant..."
                  className="w-full pl-9 pr-3 py-2 bg-slate-900 border border-slate-800 rounded-xl text-xs text-white placeholder:text-slate-500 outline-none focus:border-indigo-500"
                />
              </div>

              <div className="inline-flex rounded-xl bg-slate-900 border border-slate-800 p-0.5 text-xs">
                {(['all', 'Cloud KMS', 'HSM', 'Local'] as const).map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => {
                      setCategoryFilter(cat);
                      setBackendPage(1);
                    }}
                    className={`px-2.5 py-1.5 rounded-lg transition ${
                      categoryFilter === cat
                        ? 'bg-indigo-600 text-white font-medium'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {cat === 'all' ? 'All' : cat}
                  </button>
                ))}
              </div>

              <select
                value={tenantFilter}
                onChange={(e) => {
                  setTenantFilter(e.target.value);
                  setBackendPage(1);
                }}
                className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-xl text-xs text-slate-200 outline-none"
              >
                <option value="all">All Tenants</option>
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>

              <button
                onClick={() => load()}
                title="Refresh"
                className="p-2 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-white"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              </button>
            </div>

            {/* Table */}
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-950/60 border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-3">Backend</th>
                      <th className="px-4 py-3">Capabilities</th>
                      <th className="px-4 py-3">Tenant</th>
                      <th className="px-4 py-3">Health</th>
                      <th className="px-4 py-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {pagedBackends.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-10 text-center text-slate-500">
                          No storage backends match your filter.
                        </td>
                      </tr>
                    ) : (
                      pagedBackends.map((b) => {
                        const hr = healthResults[b.id];
                        const isHealthy = hr ? hr.ok : b.healthy;
                        const statusMsg = hr ? hr.msg : b.health_msg;
                        const tenantLabel = tenantMap[b.tenant_id]?.name || b.tenant_id || 'default';
                        return (
                          <tr
                            key={b.id}
                            onClick={() => setSelectedBackend(b)}
                            className="hover:bg-slate-800/40 cursor-pointer transition"
                          >
                            <td className="px-4 py-3.5">
                              <div className="flex items-center gap-3">
                                <div className="w-8 h-8 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center shrink-0">
                                  {iconForType(b.type)}
                                </div>
                                <div className="min-w-0">
                                  <div className="flex items-center gap-2">
                                    <span className="font-semibold text-white truncate">{b.name}</span>
                                    {b.is_default && (
                                      <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                                        DEFAULT
                                      </span>
                                    )}
                                    {b.built_in && !b.is_default && (
                                      <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-slate-800 text-slate-400">
                                        BUILT-IN
                                      </span>
                                    )}
                                  </div>
                                  <div className="text-[11px] text-slate-400 truncate mt-0.5">
                                    {labelForType(b.type)} · {categoryForType(b.type)}
                                  </div>
                                </div>
                              </div>
                            </td>
                            <td className="px-4 py-3.5">
                              <div className="flex flex-wrap gap-1">
                                {b.capabilities.post_quantum && (
                                  <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-medium inline-flex items-center gap-1">
                                    <Cpu className="w-2.5 h-2.5" /> PQC
                                  </span>
                                )}
                                {b.capabilities.supports_provisioning && (
                                  <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px] font-medium">
                                    CMK / BYOK
                                  </span>
                                )}
                                {b.capabilities.hardware_backed && (
                                  <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px] font-medium">
                                    HSM / Cloud
                                  </span>
                                )}
                                {b.capabilities.ephemeral && (
                                  <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[10px] font-medium">
                                    RAM-Only
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="px-4 py-3.5 text-slate-300">{tenantLabel}</td>
                            <td className="px-4 py-3.5">
                              <div className="flex items-center gap-1.5">
                                <span
                                  className={`w-2 h-2 rounded-full shrink-0 ${
                                    isHealthy ? 'bg-emerald-400' : 'bg-red-400'
                                  }`}
                                />
                                <span
                                  className={`truncate max-w-[180px] ${
                                    isHealthy ? 'text-emerald-300' : 'text-red-300'
                                  }`}
                                  title={statusMsg}
                                >
                                  {isHealthy ? 'Healthy' : 'Error'}
                                </span>
                              </div>
                            </td>
                            <td
                              className="px-4 py-3.5 text-right"
                              onClick={(e) => e.stopPropagation()}
                            >
                              <div className="inline-flex items-center gap-1">
                                <button
                                  onClick={() => handleTest(b.id)}
                                  disabled={testingId === b.id}
                                  className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-[11px] font-medium text-slate-200 inline-flex items-center gap-1"
                                >
                                  <Activity className="w-3 h-3" />
                                  {testingId === b.id ? 'Testing...' : 'Test'}
                                </button>
                                {!b.built_in && (
                                  <>
                                    <button
                                      onClick={() => openEditBackend(b)}
                                      title="Edit backend"
                                      className="p-1.5 rounded-lg text-slate-400 hover:text-indigo-400 hover:bg-indigo-500/10"
                                    >
                                      <Pencil className="w-3.5 h-3.5" />
                                    </button>
                                    {confirmDeleteId === b.id ? (
                                      <button
                                        onClick={() => handleDelete(b.id)}
                                        className="px-2 py-1 rounded-lg bg-red-600 hover:bg-red-500 text-white text-[11px] font-medium"
                                      >
                                        Confirm
                                      </button>
                                    ) : (
                                      <button
                                        onClick={() => setConfirmDeleteId(b.id)}
                                        title="Delete backend"
                                        className="p-1.5 rounded-lg text-slate-500 hover:text-red-400 hover:bg-red-500/10"
                                      >
                                        <Trash2 className="w-3.5 h-3.5" />
                                      </button>
                                    )}
                                  </>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
              <TablePagination
                total={filteredBackends.length}
                page={backendPage}
                pageSize={backendPageSize}
                onPageChange={setBackendPage}
                onPageSizeChange={(n) => {
                  setBackendPageSize(n);
                  setBackendPage(1);
                }}
              />
            </div>
          </div>
        )}

        {/* ==================== TENANTS TABLE ==================== */}
        {activeTab === 'tenants' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="relative flex-1 min-w-[220px] max-w-md">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={tenantSearch}
                  onChange={(e) => setTenantSearch(e.target.value)}
                  placeholder="Search tenants by name, ID, or default backend..."
                  className="w-full pl-9 pr-3 py-2 bg-slate-900 border border-slate-800 rounded-xl text-xs text-white placeholder:text-slate-500 outline-none focus:border-indigo-500"
                />
              </div>
              <button
                onClick={openCreateTenant}
                className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
              >
                <Plus className="w-3.5 h-3.5" /> Create Tenant
              </button>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-950/60 border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-4 py-3">Tenant</th>
                      <th className="px-4 py-3">Default Storage Backend</th>
                      <th className="px-4 py-3">Assigned Backends</th>
                      <th className="px-4 py-3">Description</th>
                      <th className="px-4 py-3">Created</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredTenants.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-10 text-center text-slate-500">
                          No tenants found.
                        </td>
                      </tr>
                    ) : (
                      filteredTenants.map((t) => {
                        const defBackend = backendMap[t.default_backend_id];
                        const assignedCount = backends.filter(
                          (b) => (b.tenant_id || 'default') === t.id
                        ).length;
                        return (
                          <tr key={t.id} className="hover:bg-slate-800/30 transition">
                            <td className="px-4 py-3.5">
                              <div className="flex items-center gap-2.5">
                                <div className="w-7 h-7 rounded-lg bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center shrink-0">
                                  <Building2 className="w-3.5 h-3.5 text-indigo-400" />
                                </div>
                                <div>
                                  <div className="font-semibold text-white">{t.name}</div>
                                  <button
                                    type="button"
                                    onClick={() => copyText(t.id, 'tenant ID')}
                                    className="text-[11px] font-mono text-slate-500 hover:text-indigo-400 inline-flex items-center gap-1"
                                    title="Copy tenant ID"
                                  >
                                    {t.id.length > 18 ? `${t.id.slice(0, 8)}...${t.id.slice(-4)}` : t.id}
                                    <Copy className="w-2.5 h-2.5" />
                                  </button>
                                </div>
                              </div>
                            </td>
                            <td className="px-4 py-3.5">
                              <div className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg bg-slate-950 border border-slate-800 text-slate-200">
                                {defBackend ? iconForType(defBackend.type, 'w-3 h-3') : <Database className="w-3 h-3 text-slate-400" />}
                                <span>{defBackend ? defBackend.name : t.default_backend_id}</span>
                              </div>
                            </td>
                            <td className="px-4 py-3.5 text-slate-300 tabular-nums">
                              {assignedCount} backend{assignedCount === 1 ? '' : 's'}
                            </td>
                            <td className="px-4 py-3.5 text-slate-400 max-w-xs truncate">
                              {t.description || 'Isolated key namespace'}
                            </td>
                            <td className="px-4 py-3.5 text-slate-500 tabular-nums">
                              {t.created_at ? new Date(t.created_at).toLocaleDateString() : '—'}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800/80 text-xs text-slate-400 flex items-start gap-3">
              <ShieldCheck className="w-4 h-4 text-indigo-400 shrink-0 mt-0.5" />
              <div>
                <strong className="text-slate-200">Multi-Tenant Isolation:</strong> Each tenant defines an isolated key namespace with its own default root-of-trust backend. Assign scoped RBAC bindings under <strong>Access &amp; RBAC</strong> to restrict users, API tokens, or KMIP mTLS certificates to specific tenants.
              </div>
            </div>
          </div>
        )}

        {/* ==================== PROVIDER CATALOG ==================== */}
        {activeTab === 'catalog' && (
          <div className="space-y-6">
            {(['Cloud KMS', 'HSM', 'Local'] as const).map((cat) => {
              const items = groupedCatalog[cat] || [];
              if (items.length === 0) return null;
              return (
                <div key={cat} className="space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      {cat} Providers ({items.length})
                    </h3>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                    {items.map((spec) => {
                      const isBuiltInOnly = spec.type === 'postgres' || spec.type === 'memory';
                      return (
                        <div
                          key={spec.type}
                          className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4"
                        >
                          <div className="space-y-2.5">
                            <div className="flex items-start justify-between gap-2">
                              <div className="flex items-center gap-2.5">
                                <div className="w-9 h-9 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center shrink-0">
                                  {iconForType(spec.type)}
                                </div>
                                <div>
                                  <div className="text-sm font-semibold text-white">{spec.display_name}</div>
                                  <div className="text-[11px] font-mono text-slate-500">{spec.type}</div>
                                </div>
                              </div>
                              <span className="px-2 py-0.5 rounded-md bg-slate-950 border border-slate-800 text-[10px] font-medium text-slate-400">
                                {spec.category}
                              </span>
                            </div>
                            <p className="text-xs text-slate-400 leading-relaxed">{spec.description}</p>
                            <div className="flex flex-wrap gap-1.5">
                              {spec.capabilities.post_quantum && (
                                <span className="px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-medium inline-flex items-center gap-1">
                                  <Cpu className="w-2.5 h-2.5" /> PQC Ready
                                </span>
                              )}
                              {spec.capabilities.supports_provisioning && (
                                <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px] font-medium">
                                  Native CMK / BYOK
                                </span>
                              )}
                              {spec.capabilities.supports_wrap && (
                                <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 text-[10px] font-medium">
                                  KEK Wrapping
                                </span>
                              )}
                              {spec.capabilities.hardware_backed && (
                                <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px] font-medium">
                                  Hardware / FIPS
                                </span>
                              )}
                            </div>
                          </div>

                          <div className="flex items-center justify-between pt-3 border-t border-slate-800/80">
                            <span className="text-[11px] text-slate-500 truncate pr-2">
                              {spec.capabilities.notes}
                            </span>
                            {isBuiltInOnly ? (
                              <span className="text-[11px] font-medium text-emerald-400 shrink-0">
                                Built-in &amp; Ready
                              </span>
                            ) : (
                              <button
                                onClick={() => openCreateBackend(spec.type)}
                                className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium shrink-0 inline-flex items-center gap-1"
                              >
                                <Plus className="w-3 h-3" /> Connect
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </SectionRail>

      {/* ==================== INSPECT BACKEND DRAWER ==================== */}
      <SlideOverDrawer
        open={!!selectedBackend}
        onClose={() => {
          setSelectedBackend(null);
          setConfirmDeleteId(null);
        }}
        title={selectedBackend?.name || ''}
        subtitle={
          selectedBackend
            ? `${labelForType(selectedBackend.type)} · ${categoryForType(selectedBackend.type)} · ID: ${selectedBackend.id}`
            : ''
        }
        headerExtra={
          selectedBackend?.is_default ? (
            <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
              DEFAULT
            </span>
          ) : null
        }
      >
        {selectedBackend && (() => {
          const hr = healthResults[selectedBackend.id];
          const isHealthy = hr ? hr.ok : selectedBackend.healthy;
          const statusMsg = hr ? hr.msg : selectedBackend.health_msg;
          const pubEntries = Object.entries(selectedBackend.public_config || {});
          return (
            <div className="space-y-5">
              {/* Health Banner */}
              <div
                className={`p-4 rounded-xl border flex items-start justify-between gap-3 ${
                  isHealthy
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                    : 'bg-red-500/10 border-red-500/30 text-red-300'
                }`}
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold flex items-center gap-1.5">
                    {isHealthy ? <CheckCircle2 className="w-4 h-4" /> : <AlertCircle className="w-4 h-4" />}
                    {isHealthy ? 'Backend Healthy' : 'Health Check Failed'}
                  </div>
                  <div className="text-xs opacity-90 mt-1 break-words">{statusMsg || 'Ready'}</div>
                </div>
                <button
                  onClick={() => handleTest(selectedBackend.id)}
                  disabled={testingId === selectedBackend.id}
                  className="px-3 py-1.5 rounded-lg bg-slate-900/80 border border-slate-700 hover:border-slate-500 text-xs font-medium text-white shrink-0 inline-flex items-center gap-1.5"
                >
                  <Activity className="w-3.5 h-3.5" />
                  {testingId === selectedBackend.id ? 'Testing...' : 'Test Now'}
                </button>
              </div>

              {/* Metadata Grid */}
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <div className="text-[11px] text-slate-500">Assigned Tenant</div>
                  <div className="text-xs font-semibold text-white mt-0.5">
                    {tenantMap[selectedBackend.tenant_id]?.name || selectedBackend.tenant_id}
                  </div>
                </div>
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <div className="text-[11px] text-slate-500">Provider Type</div>
                  <div className="text-xs font-semibold text-white mt-0.5 font-mono">
                    {selectedBackend.type}
                  </div>
                </div>
              </div>

              {selectedBackend.description && (
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                    Description
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{selectedBackend.description}</p>
                </div>
              )}

              {/* Capabilities Matrix */}
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  Capabilities
                </div>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  {[
                    ['Post-Quantum Ready', selectedBackend.capabilities.post_quantum],
                    ['Hardware / Cloud Root', selectedBackend.capabilities.hardware_backed],
                    ['KEK Wrapping', selectedBackend.capabilities.supports_wrap],
                    ['Native CMK / BYOK', !!selectedBackend.capabilities.supports_provisioning],
                    ['External Cloud KMS', selectedBackend.capabilities.cloud_external],
                    ['Ephemeral (RAM-Only)', selectedBackend.capabilities.ephemeral],
                  ].map(([label, enabled]) => (
                    <div
                      key={String(label)}
                      className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between"
                    >
                      <span className="text-slate-300">{label}</span>
                      <span
                        className={`text-[11px] font-medium ${
                          enabled ? 'text-emerald-400' : 'text-slate-500'
                        }`}
                      >
                        {enabled ? 'Supported' : 'No'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Public Config */}
              {pubEntries.length > 0 && (
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2">
                    Public Configuration (Secrets Redacted)
                  </div>
                  <div className="rounded-xl bg-slate-950 border border-slate-800 divide-y divide-slate-800/80">
                    {pubEntries.map(([k, v]) => (
                      <div key={k} className="px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
                        <span className="text-slate-400 font-mono">{k}</span>
                        <span className="text-slate-200 font-mono truncate max-w-[260px]" title={v}>
                          {v}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Footer Actions */}
              {!selectedBackend.built_in && (
                <div className="pt-4 border-t border-slate-800 flex items-center justify-between gap-2">
                  {confirmDeleteId === selectedBackend.id ? (
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-red-300">Remove this backend?</span>
                      <button
                        onClick={() => handleDelete(selectedBackend.id)}
                        className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-medium text-white"
                      >
                        Yes, Delete
                      </button>
                      <button
                        onClick={() => setConfirmDeleteId(null)}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-300"
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <button
                      onClick={() => setConfirmDeleteId(selectedBackend.id)}
                      className="px-3 py-1.5 rounded-lg border border-red-500/30 text-red-400 hover:bg-red-500/10 text-xs font-medium inline-flex items-center gap-1.5"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Delete Backend
                    </button>
                  )}

                  <button
                    onClick={() => openEditBackend(selectedBackend)}
                    className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white inline-flex items-center gap-1.5"
                  >
                    <Pencil className="w-3.5 h-3.5" /> Edit Configuration
                  </button>
                </div>
              )}
            </div>
          );
        })()}
      </SlideOverDrawer>

      {/* ==================== CONNECT / EDIT BACKEND DRAWER ==================== */}
      <SlideOverDrawer
        open={backendDrawerOpen}
        onClose={() => {
          setBackendDrawerOpen(false);
          setEditingId(null);
        }}
        title={editingId ? `Edit Backend: ${name}` : 'Connect Key Storage Backend'}
        subtitle={
          editingId
            ? `Update ${labelForType(selectedType)} connection settings and tenant assignment`
            : 'Register an HSM or Cloud KMS root of trust — secrets are AES-256-GCM encrypted at rest'
        }
      >
        <form onSubmit={handleSaveBackend} className="space-y-6">
          {error && (
            <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" /> {error}
            </div>
          )}
          {/* Step 1: Provider Selection (Create only) */}
          {!editingId && (
            <div className="space-y-2.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                1. Choose Provider
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {catalog
                  .filter((s) => s.type !== 'postgres' && s.type !== 'memory')
                  .map((spec) => {
                    const active = selectedType === spec.type;
                    return (
                      <button
                        key={spec.type}
                        type="button"
                        onClick={() => {
                          setSelectedType(spec.type);
                          setCfgValues(
                            spec.type === 'aws-kms'
                              ? { region: 'us-east-1', pending_window_days: '7' }
                              : {}
                          );
                          setShowAdvanced(false);
                          setRevealedSecrets({});
                        }}
                        className={`p-3 rounded-xl border text-left transition ${
                          active
                            ? 'bg-indigo-600/15 border-indigo-500 text-white'
                            : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1 mb-1.5">
                          {iconForType(spec.type)}
                          <span className="text-[10px] font-semibold uppercase tracking-wide opacity-75">
                            {spec.category}
                          </span>
                        </div>
                        <div className="text-xs font-semibold leading-tight">{spec.display_name}</div>
                      </button>
                    );
                  })}
              </div>
              {currentSpec && (
                <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 text-xs text-slate-400 leading-relaxed">
                  {currentSpec.description}
                </div>
              )}
            </div>
          )}

          {/* Step 2: Identity & Tenant */}
          <div className="space-y-3.5 pt-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {editingId ? 'Identity & Tenant' : '2. Identity & Tenant Scope'}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-300">
                  Backend Name <span className="text-red-400">*</span>
                </label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="prod-aws-kms-us-east"
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-300">Assigned Tenant</label>
                <select
                  value={tenantId}
                  onChange={(e) => setTenantId(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none"
                >
                  {tenants.length === 0 ? (
                    <option value="default">Default Tenant</option>
                  ) : (
                    tenants.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name}
                      </option>
                    ))
                  )}
                </select>
              </div>
            </div>
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-300">Description (Optional)</label>
              <input
                type="text"
                value={desc}
                onChange={(e) => setDesc(e.target.value)}
                placeholder="Production root of trust for S3 SSE-KMS and KEK wrapping"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none"
              />
            </div>
          </div>

          {/* Step 3: Provider Configuration */}
          <div className="pt-4 border-t border-slate-800">
            {renderProviderConfigSections()}
          </div>

          {/* Encryption Notice */}
          <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 text-[11px] text-slate-400 flex items-start gap-2.5">
            <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
            <span>
              All secret credentials are encrypted with CryptKeeper&apos;s barrier key (AES-256-GCM) before storage in PostgreSQL and automatically synchronized across HA pods.
            </span>
          </div>

          {/* Form Actions */}
          <div className="flex items-center justify-end gap-2 pt-3 border-t border-slate-800">
            <button
              type="button"
              onClick={() => {
                setBackendDrawerOpen(false);
                setEditingId(null);
              }}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingBackend}
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <KeyRound className="w-3.5 h-3.5" />
              {savingBackend
                ? 'Saving...'
                : editingId
                  ? 'Save Changes'
                  : 'Save & Register Backend'}
            </button>
          </div>
        </form>
      </SlideOverDrawer>

      {/* ==================== CREATE TENANT DRAWER ==================== */}
      <SlideOverDrawer
        open={tenantDrawerOpen}
        onClose={() => setTenantDrawerOpen(false)}
        title="Create KMaaS Tenant"
        subtitle="Create an isolated cryptographic namespace with a dedicated default storage backend"
      >
        <form onSubmit={handleCreateTenant} className="space-y-5">
          {error && (
            <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" /> {error}
            </div>
          )}
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-300">
              Tenant Name <span className="text-red-400">*</span>
            </label>
            <input
              type="text"
              required
              value={tenantName}
              onChange={(e) => setTenantName(e.target.value)}
              placeholder="e.g. Payments Engineering, EU-Prod, Platform Core"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none"
            />
            <p className="text-[11px] text-slate-500">
              Used to scope KMS keys, storage backends, and RBAC role bindings.
            </p>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-300">Description (Optional)</label>
            <textarea
              rows={2}
              value={tenantDesc}
              onChange={(e) => setTenantDesc(e.target.value)}
              placeholder="PCI-DSS cardholder data encryption keys and S3 CMKs"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none"
            />
          </div>

          <div className="space-y-2">
            <label className="block text-xs font-medium text-slate-300">
              Default Key Storage Backend <span className="text-red-400">*</span>
            </label>
            <p className="text-[11px] text-slate-500">
              New keys created in this tenant will default to this root of trust unless overridden.
            </p>
            <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
              {backends.map((b) => {
                const selected = tenantBackend === b.id;
                return (
                  <button
                    key={b.id}
                    type="button"
                    onClick={() => setTenantBackend(b.id)}
                    className={`w-full p-3 rounded-xl border text-left transition flex items-center justify-between gap-3 ${
                      selected
                        ? 'bg-indigo-600/15 border-indigo-500 text-white'
                        : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div className="w-8 h-8 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-center shrink-0">
                        {iconForType(b.type)}
                      </div>
                      <div className="min-w-0">
                        <div className="text-xs font-semibold truncate">{b.name}</div>
                        <div className="text-[11px] text-slate-400 truncate">
                          {labelForType(b.type)} · {categoryForType(b.type)}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      {b.capabilities.supports_provisioning && (
                        <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 text-[10px] font-medium">
                          CMK
                        </span>
                      )}
                      {b.is_default && (
                        <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 text-[10px] font-medium">
                          DEFAULT
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center justify-end gap-2 pt-3 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setTenantDrawerOpen(false)}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingTenant}
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Building2 className="w-3.5 h-3.5" />
              {savingTenant ? 'Creating...' : 'Create Tenant'}
            </button>
          </div>
        </form>
      </SlideOverDrawer>
    </div>
  );
};
