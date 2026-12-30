import React, { useEffect, useMemo, useState } from 'react';
import { FolderKey, Plus, Eye, EyeOff, AlertCircle, CheckCircle2, RefreshCw, Trash2, Radio, Search, Copy, Tag, Pencil } from 'lucide-react';
import { api } from '../api';
import { copyToClipboard } from '../utils/clipboard';
import { SecretItem, SecretPath } from '../types';
import { TablePagination } from '../components/TablePagination';
import { TagEditor } from '../components/TagEditor';
import { SlideOverDrawer } from '../components/SlideOverDrawer';
import { SecretEditor, SecretEditorSave } from '../components/SecretEditor';
import { formatSecretDisplay, secretKindLabel } from '../secretValue';

interface SyncRule {
  id: string;
  name: string;
  namespace_path: string;
  platform: string;
  target_path: string;
  enabled: boolean;
  auto_sync: boolean;
  last_status: string;
  last_error?: string;
  last_synced_at?: string;
  synced_count: number;
}

export const SecretsPage: React.FC = () => {
  const [paths, setPaths] = useState<SecretPath[]>([]);
  const [selectedPath, setSelectedPath] = useState<SecretPath | null>(null);
  const [nsTab, setNsTab] = useState<'secrets' | 'sync' | 'tags'>('secrets');
  const [secrets, setSecrets] = useState<SecretItem[]>([]);
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [decryptedValues, setDecryptedValues] = useState<Record<string, string>>({});

  const fetchDecryptedValue = async (s: SecretItem): Promise<string> => {
    if (decryptedValues[s.id] !== undefined) return decryptedValues[s.id];
    if (!selectedPath) return '';
    const detail = await api.get<SecretItem>(
      `/secrets/version?path=${encodeURIComponent(selectedPath.path)}&key=${encodeURIComponent(s.key)}&version=${s.version}`
    );
    const val = detail?.value ?? '';
    setDecryptedValues((prev) => ({ ...prev, [s.id]: val }));
    return val;
  };

  const handleToggleReveal = async (s: SecretItem) => {
    if (revealed[s.id]) {
      setRevealed((r) => ({ ...r, [s.id]: false }));
      return;
    }
    setError('');
    try {
      await fetchDecryptedValue(s);
      setRevealed((r) => ({ ...r, [s.id]: true }));
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to decrypt "${s.key}"`);
    }
  };

  const handleCopySecret = async (s: SecretItem) => {
    setError('');
    try {
      const val = await fetchDecryptedValue(s);
      const ok = await copyToClipboard(val);
      if (!ok) throw new Error(`Could not copy "${s.key}"`);
      setNotice(`Copied decrypted "${s.key}" value`);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to copy "${s.key}"`);
    }
  };

  const handleDeleteSecret = async (s: SecretItem) => {
    if (!selectedPath) return;
    if (!window.confirm(`Delete secret "${s.key}" (v${s.version}) from ${selectedPath.path}?`)) return;
    setError('');
    try {
      await api.del(
        `/secrets/delete?path=${encodeURIComponent(selectedPath.path)}&key=${encodeURIComponent(s.key)}&version=${s.version}`
      );
      setNotice(`Deleted secret "${s.key}"`);
      await loadSecrets(selectedPath);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to delete "${s.key}"`);
    }
  };
  const [nsSearch, setNsSearch] = useState('');
  const [secretSearch, setSecretSearch] = useState('');
  const [secretPage, setSecretPage] = useState(1);
  const [secretPageSize, setSecretPageSize] = useState(25);

  // Create path
  const [showPathForm, setShowPathForm] = useState(false);
  const [pathName, setPathName] = useState('/projects/app');

  const [editorOpen, setEditorOpen] = useState(false);
  const [editingSecret, setEditingSecret] = useState<SecretItem | null>(null);
  const [editorValue, setEditorValue] = useState('');
  const [editorSaving, setEditorSaving] = useState(false);

  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  // External Sync Rules (Event-Driven + Periodic Reconcile)
  const [syncRules, setSyncRules] = useState<SyncRule[]>([]);
  const [showSyncForm, setShowSyncForm] = useState(false);
  const [syncName, setSyncName] = useState('');
  const [syncPlatform, setSyncPlatform] = useState('vault');
  const [syncTarget, setSyncTarget] = useState('');
  const [syncEndpoint, setSyncEndpoint] = useState('http://127.0.0.1:8200');
  const [syncToken, setSyncToken] = useState('');
  const [syncMount, setSyncMount] = useState('secret');
  const [syncKvVer, setSyncKvVer] = useState('2');
  const [syncAuto, setSyncAuto] = useState(true);

  const loadSyncRules = async () => {
    const data = await api.get<SyncRule[]>('/sync/rules').catch(() => []);
    setSyncRules(Array.isArray(data) ? data : []);
  };

  const loadPaths = async () => {
    try {
      const data = await api.get<SecretPath[]>('/paths');
      const list = Array.isArray(data) ? data : [];
      setPaths(list);
      if (!selectedPath && list.length > 0) {
        setSelectedPath(list[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load paths');
    }
  };

  const loadSecrets = async (p: SecretPath) => {
    setError('');
    try {
      const data = await api.get<SecretItem[]>(
        `/secrets?path=${encodeURIComponent(p.path)}`
      );
      setSecrets(Array.isArray(data) ? data : []);
    } catch (err) {
      setSecrets([]);
      setError(err instanceof Error ? err.message : 'Unable to list secrets for this path (check policy)');
    }
  };

  useEffect(() => {
    loadPaths();
    loadSyncRules();
  }, []);

  useEffect(() => {
    if (selectedPath) loadSecrets(selectedPath);
  }, [selectedPath]);

  const handleCreatePath = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.post('/paths', { path: pathName, engine_type: 'kv' });
      setShowPathForm(false);
      setNotice(`Created secret namespace ${pathName}`);
      await loadPaths();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create path');
    }
  };

  const openCreateEditor = () => {
    setEditingSecret(null);
    setEditorValue('');
    setEditorOpen(true);
  };

  const openEditEditor = async (s: SecretItem) => {
    setError('');
    try {
      const val = await fetchDecryptedValue(s);
      setEditingSecret(s);
      setEditorValue(val);
      setEditorOpen(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to load "${s.key}" for editing`);
    }
  };

  const handleSaveSecret = async (payload: SecretEditorSave) => {
    if (!selectedPath) return;
    setError('');
    setEditorSaving(true);
    try {
      await api.post(`/secrets?path=${encodeURIComponent(selectedPath.path)}`, {
        path_id: selectedPath.id,
        key: payload.key,
        value: payload.value,
        is_multi_value: payload.isMultiValue,
        multi_value: payload.multiValue,
      });
      setEditorOpen(false);
      setEditingSecret(null);
      setEditorValue('');
      setDecryptedValues((prev) => {
        const next = { ...prev };
        if (editingSecret) delete next[editingSecret.id];
        return next;
      });
      setNotice(
        editingSecret
          ? `Updated secret "${payload.key}" in ${selectedPath.path}`
          : `Stored secret "${payload.key}" in ${selectedPath.path}`
      );
      await loadSecrets(selectedPath);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to write secret (ensure policy grants create)';
      setError(message);
      throw err instanceof Error ? err : new Error(message);
    } finally {
      setEditorSaving(false);
    }
  };

  const handleCreateSyncRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedPath) return;
    setError('');
    try {
      const cfg: Record<string, string> =
        syncPlatform === 'webhook'
          ? { url: syncEndpoint }
          : syncPlatform === 'aws'
          ? { region: syncEndpoint || 'us-east-1', access_key_id: syncMount, secret_access_key: syncToken }
          : syncPlatform === 'azure'
          ? { vault_url: syncEndpoint, client_id: syncMount, client_secret: syncToken, tenant_id: syncTarget }
          : {
              address: syncEndpoint,
              token: syncToken,
              mount: syncMount,
              kv_version: syncKvVer,
            };
      await api.post('/sync/rules', {
        name: syncName,
        namespace_path: selectedPath.path,
        platform: syncPlatform,
        target_path: syncTarget || selectedPath.path,
        auto_sync: syncAuto,
        config: cfg,
      });
      setSyncName('');
      setSyncToken('');
      setShowSyncForm(false);
      setNotice(`Created ${syncAuto ? 'event-driven ' : ''}sync rule for ${selectedPath.path}`);
      await loadSyncRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create sync rule');
    }
  };

  const handleTriggerSync = async (id: string) => {
    setError('');
    try {
      await api.post(`/sync/rules/${id}/trigger`);
      setNotice('Sync completed');
      await loadSyncRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sync failed');
      await loadSyncRules();
    }
  };

  const handleDeleteSync = async (id: string) => {
    setError('');
    try {
      await api.del(`/sync/rules/${id}`);
      setNotice('Deleted sync rule');
      await loadSyncRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete sync rule');
    }
  };

  const pathSyncRules = selectedPath
    ? syncRules.filter((r) => r.namespace_path === selectedPath.path)
    : [];

  const filteredPaths = useMemo(() => {
    const q = nsSearch.trim().toLowerCase();
    return q ? paths.filter((p) => p.path.toLowerCase().includes(q)) : paths;
  }, [paths, nsSearch]);

  const filteredSecrets = useMemo(() => {
    const q = secretSearch.trim().toLowerCase();
    return q ? secrets.filter((s) => s.key.toLowerCase().includes(q)) : secrets;
  }, [secrets, secretSearch]);

  const pagedSecrets = useMemo(() => {
    const start = (secretPage - 1) * secretPageSize;
    return filteredSecrets.slice(start, start + secretPageSize);
  }, [filteredSecrets, secretPage, secretPageSize]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Secrets Vault</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Versioned key-value secret namespaces with envelope encryption &amp; WAL durability
          </p>
        </div>
        <button
          onClick={() => setShowPathForm((v) => !v)}
          className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-sm font-medium text-white flex items-center gap-2"
        >
          <Plus className="w-4 h-4" /> New Namespace
        </button>
      </div>

      {notice && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4" /> {notice}
        </div>
      )}
      {error && (
        <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-300 text-sm flex items-center gap-2">
          <AlertCircle className="w-4 h-4" /> {error}
        </div>
      )}

      {showPathForm && (
        <form
          onSubmit={handleCreatePath}
          className="bg-slate-900 border border-indigo-500/30 rounded-xl p-5 flex flex-wrap items-end gap-3"
        >
          <div className="flex-1 min-w-[240px]">
            <label className="block text-xs text-slate-400 mb-1">Namespace Path</label>
            <input
              type="text"
              required
              value={pathName}
              onChange={(e) => setPathName(e.target.value)}
              placeholder="/projects/payments"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
            />
          </div>
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium text-white"
          >
            Create Namespace
          </button>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-3 bg-slate-900/70 border border-slate-800 rounded-2xl p-4 space-y-3">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 px-1">
            Namespaces ({paths.length})
          </div>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={nsSearch}
              onChange={(e) => setNsSearch(e.target.value)}
              placeholder="Filter namespaces..."
              className="w-full pl-8 pr-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
            />
          </div>
          {filteredPaths.length === 0 ? (
            <p className="text-sm text-slate-500 py-8 text-center">No matching namespaces.</p>
          ) : (
            <div className="space-y-1 max-h-[calc(100vh-320px)] overflow-y-auto pr-1">
              {filteredPaths.map((p) => {
                const ruleCount = syncRules.filter((r) => r.namespace_path === p.path).length;
                return (
                  <button
                    key={p.id}
                    onClick={() => {
                      setSelectedPath(p);
                      setShowSyncForm(false);
                      setEditorOpen(false);
                      setEditingSecret(null);
                      setSecretPage(1);
                    }}
                    className={`w-full px-3 py-2 rounded-lg flex items-center justify-between text-left transition ${
                      selectedPath?.id === p.id
                        ? 'bg-indigo-600/15 text-indigo-300 font-medium'
                        : 'text-slate-300 hover:bg-slate-800/50'
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <FolderKey className="w-4 h-4 text-indigo-400 shrink-0" />
                      <span className="text-xs truncate">{p.path}</span>
                    </div>
                    {ruleCount > 0 && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 flex items-center gap-1 shrink-0">
                        <Radio className="w-2.5 h-2.5" /> {ruleCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="lg:col-span-9 bg-slate-900/70 border border-slate-800 rounded-2xl overflow-hidden flex flex-col">
          <div className="p-5 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-white font-mono">
                {selectedPath ? selectedPath.path : 'Select a namespace'}
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                {secrets.length} secrets · {pathSyncRules.length} external sync rule(s)
              </p>
            </div>

            {selectedPath && (
              <div className="flex items-center gap-2">
                <div className="flex bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs">
                  <button
                    onClick={() => setNsTab('secrets')}
                    className={`px-3 py-1 rounded-md transition ${
                      nsTab === 'secrets' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    Secrets ({secrets.length})
                  </button>
                  <button
                    onClick={() => setNsTab('sync')}
                    className={`px-3 py-1 rounded-md flex items-center gap-1.5 transition ${
                      nsTab === 'sync' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Radio className="w-3 h-3 text-emerald-400" />
                    External Sync ({pathSyncRules.length})
                  </button>
                  <button
                    onClick={() => setNsTab('tags')}
                    className={`px-3 py-1 rounded-md flex items-center gap-1.5 transition ${
                      nsTab === 'tags' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Tag className="w-3 h-3 text-indigo-400" />
                    Tags ({Object.keys(selectedPath.tags || {}).length})
                  </button>
                </div>

                {nsTab === 'secrets' && (
                  <button
                    onClick={openCreateEditor}
                    className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
                  >
                    <Plus className="w-3.5 h-3.5" /> Add Secret
                  </button>
                )}
                {nsTab === 'sync' && (
                  <button
                    onClick={() => setShowSyncForm((v) => !v)}
                    className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
                  >
                    <Plus className="w-3.5 h-3.5" /> Add Sync Rule
                  </button>
                )}
              </div>
            )}
          </div>

          {nsTab === 'secrets' && (
            <div className="flex-1 flex flex-col">
              <div className="px-5 py-3 border-b border-slate-800/70 flex items-center justify-between gap-3">
                <div className="relative flex-1 max-w-xs">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={secretSearch}
                    onChange={(e) => { setSecretSearch(e.target.value); setSecretPage(1); }}
                    placeholder="Filter secrets by key..."
                    className="w-full pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
                  />
                </div>
              </div>

              {filteredSecrets.length === 0 ? (
                <p className="text-sm text-slate-500 py-12 text-center">
                  No secrets in this namespace yet.
                </p>
              ) : (
                <div className="overflow-x-auto flex-1">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800/80 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        <th className="py-3 px-5">Secret Key</th>
                        <th className="py-3 px-4">Type</th>
                        <th className="py-3 px-4">Value</th>
                        <th className="py-3 px-4">Version</th>
                        <th className="py-3 px-5 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 text-xs">
                      {pagedSecrets.map((s) => (
                        <tr key={s.id} className="hover:bg-slate-800/40 transition">
                          <td className="py-3 px-5 font-medium text-sm text-white">{s.key}</td>
                          <td className="py-3 px-4">
                            <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] uppercase tracking-wide">
                              {secretKindLabel({
                                is_multi_value: s.is_multi_value,
                                value: revealed[s.id] ? decryptedValues[s.id] : undefined,
                              })}
                            </span>
                          </td>
                          <td className="py-3 px-4 text-slate-400">
                            {revealed[s.id] ? (
                              <pre className="text-emerald-400 text-xs break-all whitespace-pre-wrap font-mono max-w-xl">
                                {formatSecretDisplay(decryptedValues[s.id] ?? s.value ?? '')}
                              </pre>
                            ) : (
                              '••••••••••••'
                            )}
                          </td>
                          <td className="py-3 px-4 text-slate-400">v{s.version}</td>
                          <td className="py-3 px-5 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                onClick={() => handleToggleReveal(s)}
                                title={revealed[s.id] ? 'Hide value' : 'Reveal decrypted value'}
                                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
                              >
                                {revealed[s.id] ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                              </button>
                              <button
                                onClick={() => handleCopySecret(s)}
                                title="Copy decrypted value"
                                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
                              >
                                <Copy className="w-3.5 h-3.5" />
                              </button>
                              <button
                                onClick={() => openEditEditor(s)}
                                title="Edit secret"
                                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
                              >
                                <Pencil className="w-3.5 h-3.5" />
                              </button>
                              <button
                                onClick={() => handleDeleteSecret(s)}
                                title="Delete secret"
                                className="p-1.5 rounded-lg text-slate-400 hover:text-red-400 hover:bg-slate-800"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <TablePagination
                total={filteredSecrets.length}
                page={secretPage}
                pageSize={secretPageSize}
                onPageChange={setSecretPage}
                onPageSizeChange={setSecretPageSize}
              />
            </div>
          )}

          {nsTab === 'sync' && selectedPath && (
            <div className="p-5 space-y-4">
              {showSyncForm && (
                <form onSubmit={handleCreateSyncRule} className="p-4 rounded-xl bg-slate-950 border border-indigo-500/30 space-y-3">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    <input required placeholder="Rule Name (e.g. prod-vault-sync)" value={syncName} onChange={(e) => setSyncName(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs text-white" />
                    <select value={syncPlatform} onChange={(e) => setSyncPlatform(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs text-white">
                      <option value="vault">HashiCorp Vault</option>
                      <option value="aws">AWS Secrets / SSM</option>
                      <option value="azure">Azure Key Vault</option>
                      <option value="webhook">HTTP Webhook</option>
                    </select>
                    <input required placeholder={syncPlatform === 'webhook' ? 'https://hooks.example.com/sync' : 'http://127.0.0.1:8200'} value={syncEndpoint} onChange={(e) => setSyncEndpoint(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                  </div>

                  {syncPlatform === 'vault' && (
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <input required type="password" placeholder="Vault Token (hvs.... or root)" value={syncToken} onChange={(e) => setSyncToken(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                      <input placeholder="KV Mount (default: secret)" value={syncMount} onChange={(e) => setSyncMount(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                      <select value={syncKvVer} onChange={(e) => setSyncKvVer(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs text-white">
                        <option value="2">KV v2 (/v1/mount/data/...)</option>
                        <option value="1">KV v1 (/v1/mount/...)</option>
                      </select>
                      <input placeholder={`Target Prefix (${selectedPath.path})`} value={syncTarget} onChange={(e) => setSyncTarget(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                    </div>
                  )}

                  {syncPlatform === 'aws' && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <input required placeholder="AWS Access Key ID" value={syncMount} onChange={(e) => setSyncMount(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                      <input required type="password" placeholder="AWS Secret Access Key" value={syncToken} onChange={(e) => setSyncToken(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                    </div>
                  )}

                  {syncPlatform === 'azure' && (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                      <input required placeholder="Azure Tenant ID" value={syncTarget} onChange={(e) => setSyncTarget(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                      <input required placeholder="Azure Client ID" value={syncMount} onChange={(e) => setSyncMount(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                      <input required type="password" placeholder="Azure Client Secret" value={syncToken} onChange={(e) => setSyncToken(e.target.value)} className="px-3 py-2 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono text-white" />
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-2">
                    <label className="flex items-center gap-1.5 text-xs text-slate-300">
                      <input type="checkbox" checked={syncAuto} onChange={(e) => setSyncAuto(e.target.checked)} />
                      Auto-sync on create, update, rotate &amp; delete
                    </label>
                    <button type="submit" className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">Save Rule</button>
                  </div>
                </form>
              )}

              {pathSyncRules.length === 0 ? (
                <p className="text-xs text-slate-500 py-8 text-center">
                  No external sync rules attached to <code className="text-slate-300">{selectedPath.path}</code> yet.
                </p>
              ) : (
                <div className="space-y-2">
                  {pathSyncRules.map((r) => (
                    <div key={r.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-white">{r.name}</span>
                          <span className="text-slate-500">→</span>
                          <span className="uppercase px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">{r.platform}</span>
                          {r.auto_sync && <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 text-[10px]">AUTO-EVENT</span>}
                        </div>
                        <div className="text-slate-500 mt-1 break-all">
                          Status: <span className={r.last_status === 'synced' ? 'text-emerald-400' : r.last_status === 'error' ? 'text-red-400' : 'text-slate-400'}>{r.last_status}</span>
                          {r.last_error ? ` (${r.last_error})` : ` · ${r.synced_count} synced`}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button onClick={() => handleTriggerSync(r.id)} className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 flex items-center gap-1">
                          <RefreshCw className="w-3 h-3" /> Sync Now
                        </button>
                        <button onClick={() => handleDeleteSync(r.id)} className="p-1 text-slate-500 hover:text-red-400">
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {nsTab === 'tags' && selectedPath && (
            <div className="p-5">
              <TagEditor
                tags={selectedPath.tags || {}}
                onSave={async (nextTags) => {
                  setError('');
                  try {
                    const updated = await api.put<SecretPath>(`/paths/${selectedPath.id}/tags`, { tags: nextTags });
                    setSelectedPath(updated);
                    setPaths((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
                    setNotice(`Updated enterprise metadata tags for ${updated.path}`);
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'Failed to update namespace tags');
                  }
                }}
              />
            </div>
          )}
        </div>
      </div>

      <SlideOverDrawer
        open={editorOpen && !!selectedPath}
        onClose={() => {
          setEditorOpen(false);
          setEditingSecret(null);
          setEditorValue('');
        }}
        title={editingSecret ? `Edit ${editingSecret.key}` : 'Add Secret'}
        subtitle={
          selectedPath
            ? `${selectedPath.path}${editingSecret ? ` · current v${editingSecret.version}` : ''}`
            : undefined
        }
      >
        <SecretEditor
          key={editingSecret?.id || 'create'}
          mode={editingSecret ? 'edit' : 'create'}
          initialKey={editingSecret?.key}
          initialValue={editorValue}
          initialMultiValue={editingSecret?.is_multi_value}
          saving={editorSaving}
          onCancel={() => {
            setEditorOpen(false);
            setEditingSecret(null);
            setEditorValue('');
          }}
          onSave={handleSaveSecret}
        />
      </SlideOverDrawer>
    </div>
  );
};
