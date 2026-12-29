import React, { useEffect, useMemo, useState } from 'react';
import {
  Plus,
  RotateCw,
  Cpu,
  Lock,
  Unlock,
  FileSignature,
  CheckCircle2,
  Trash2,
  PauseCircle,
  PlayCircle,
  Sparkles,
  AlertCircle,
  KeyRound,
  Search,
  Copy,
  Database,
  Clock,
  Layers,
  Tag,
  Shield,
  X,
} from 'lucide-react';
import { api } from '../api';
import { AlgorithmInfo, BackendInfo, ManagedKey } from '../types';

interface KeyVersionItem {
  id: string;
  key_id: string;
  version: number;
  state: string;
  created_at: string;
}

export const KmsPage: React.FC = () => {
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [algorithms, setAlgorithms] = useState<AlgorithmInfo[]>([]);
  const [backends, setBackends] = useState<BackendInfo[]>([]);
  const [selected, setSelected] = useState<ManagedKey | null>(null);
  const [versions, setVersions] = useState<KeyVersionItem[]>([]);

  // Top filter bar state
  const [search, setSearch] = useState('');
  const [filterClass, setFilterClass] = useState<'all' | 'pqc' | 'classical'>('all');
  const [filterState, setFilterState] = useState<string>('all');
  const [filterAlg, setFilterAlg] = useState<string>('all');
  const [filterBackend, setFilterBackend] = useState<string>('all');
  const [hideDestroyed, setHideDestroyed] = useState<boolean>(false);

  const [showCreate, setShowCreate] = useState(false);

  // Create form
  const [newName, setNewName] = useState('');
  const [newAlg, setNewAlg] = useState('ML-KEM-768');
  const [newBackend, setNewBackend] = useState('postgres');
  const [newDesc, setNewDesc] = useState('');

  // Crypto playground state
  const [inputText, setInputText] = useState('Hello Post-Quantum World!');
  const [ciphertext, setCiphertext] = useState('');
  const [decrypted, setDecrypted] = useState('');
  const [signature, setSignature] = useState('');
  const [verifyResult, setVerifyResult] = useState<boolean | null>(null);
  const [kemCT, setKemCT] = useState('');
  const [kemSS1, setKemSS1] = useState('');
  const [kemSS2, setKemSS2] = useState('');
  const [pubKeyB64, setPubKeyB64] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [k, algs, bks] = await Promise.all([
      api.get<ManagedKey[]>('/kms/keys').catch(() => []),
      api.get<AlgorithmInfo[]>('/kms/algorithms').catch(() => []),
      api.get<BackendInfo[]>('/kms/backends').catch(() => []),
    ]);
    const list = Array.isArray(k) ? k : [];
    setKeys(list);
    setAlgorithms(Array.isArray(algs) ? algs : []);
    setBackends(Array.isArray(bks) ? bks : []);
    if (selected) {
      const updated = list.find((item) => item.id === selected.id) || null;
      setSelected(updated);
    } else if (list.length > 0) {
      setSelected(list[0]);
    }
  };

  useEffect(() => {
    load();
  }, []);

  // Load version history whenever selected key changes
  useEffect(() => {
    if (!selected) {
      setVersions([]);
      return;
    }
    api
      .get<{ key: ManagedKey; versions: KeyVersionItem[] }>(`/kms/keys/${selected.id}`)
      .then((res) => {
        setVersions(Array.isArray(res.versions) ? res.versions : []);
      })
      .catch(() => setVersions([]));
  }, [selected?.id, selected?.current_version, selected?.state]);

  const resetPlayground = () => {
    setCiphertext('');
    setDecrypted('');
    setSignature('');
    setVerifyResult(null);
    setKemCT('');
    setKemSS1('');
    setKemSS2('');
    setPubKeyB64('');
    setError('');
    setNotice('');
  };

  const copyText = (val: string, label: string) => {
    navigator.clipboard.writeText(val);
    setNotice(`Copied ${label} to clipboard`);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const created = await api.post<ManagedKey>('/kms/keys', {
        name: newName,
        algorithm: newAlg,
        backend_id: newBackend,
        description: newDesc,
      });
      setNewName('');
      setNewDesc('');
      setShowCreate(false);
      await load();
      setSelected(created);
      resetPlayground();
      setNotice(`Created ${created.algorithm} key "${created.name}" (persisted to WAL)`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create key');
    }
  };

  const handleRotate = async (key: ManagedKey) => {
    setError('');
    try {
      const updated = await api.post<ManagedKey>(`/kms/keys/${key.id}/rotate`);
      await load();
      setSelected(updated);
      setNotice(`Rotated "${updated.name}" to version v${updated.current_version}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rotate failed');
    }
  };

  const handleRotationPolicy = async (key: ManagedKey, intervalDays: number) => {
    setError('');
    try {
      const updated = await api.put<ManagedKey>(`/kms/keys/${key.id}/rotation-policy`, {
        interval_days: intervalDays,
      });
      await load();
      setSelected(updated);
      setNotice(
        intervalDays > 0
          ? `Enabled automatic ${intervalDays}-day rotation for "${updated.name}"`
          : `Disabled automatic rotation for "${updated.name}"`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update rotation policy');
    }
  };

  const handleRequestQuorumDestroy = async (key: ManagedKey) => {
    setError('');
    try {
      await api.post('/quorum/requests', {
        action: 'kms_destroy_key',
        resource_id: key.id,
        resource_name: key.name,
        reason: 'Requested from KMS Console (dual-control required)',
      });
      setNotice(`Submitted Dual-Control Quorum Destroy request for "${key.name}". A second admin must approve under Access & RBAC → Quorum Approvals.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to submit quorum request');
    }
  };

  const handleState = async (key: ManagedKey, state: ManagedKey['state']) => {
    setError('');
    try {
      const updated = await api.put<ManagedKey>(`/kms/keys/${key.id}/state`, { state });
      await load();
      setSelected(updated);
      setNotice(`Updated "${updated.name}" state to ${updated.state}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'State update failed');
    }
  };

  const handleEncrypt = async () => {
    if (!selected) return;
    setError('');
    try {
      const res = await api.post<{ ciphertext: string; version: number }>(
        `/kms/keys/${selected.id}/encrypt`,
        { plaintext: inputText }
      );
      setCiphertext(res.ciphertext);
      setDecrypted('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Encrypt failed');
    }
  };

  const handleDecrypt = async () => {
    if (!selected || !ciphertext) return;
    setError('');
    try {
      const res = await api.post<{ plaintext: string }>(`/kms/keys/${selected.id}/decrypt`, {
        ciphertext,
      });
      setDecrypted(res.plaintext);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decrypt failed');
    }
  };

  const handleEncapsulate = async () => {
    if (!selected) return;
    setError('');
    try {
      const res = await api.post<{ ciphertext_b64: string; shared_secret_b64: string }>(
        `/kms/keys/${selected.id}/encapsulate`
      );
      setKemCT(res.ciphertext_b64);
      setKemSS1(res.shared_secret_b64);
      setKemSS2('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Encapsulate failed');
    }
  };

  const handleDecapsulate = async () => {
    if (!selected || !kemCT) return;
    setError('');
    try {
      const res = await api.post<{ shared_secret_b64: string }>(
        `/kms/keys/${selected.id}/decapsulate`,
        { ciphertext_b64: kemCT }
      );
      setKemSS2(res.shared_secret_b64);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decapsulate failed');
    }
  };

  const handleSign = async () => {
    if (!selected) return;
    setError('');
    try {
      const res = await api.post<{ signature_b64: string }>(`/kms/keys/${selected.id}/sign`, {
        message: inputText,
      });
      setSignature(res.signature_b64);
      setVerifyResult(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign failed');
    }
  };

  const handleVerify = async () => {
    if (!selected || !signature) return;
    setError('');
    try {
      const res = await api.post<{ valid: boolean }>(`/kms/keys/${selected.id}/verify`, {
        message: inputText,
        signature_b64: signature,
      });
      setVerifyResult(res.valid);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verify failed');
    }
  };

  const handleExportPublic = async () => {
    if (!selected) return;
    setError('');
    try {
      const res = await api.get<{ public_key_b64: string }>(`/kms/keys/${selected.id}/public`);
      setPubKeyB64(res.public_key_b64 || '(Symmetric key — no public key)');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed');
    }
  };

  const uniqueAlgs = useMemo(
    () => Array.from(new Set(keys.map((k) => k.algorithm))).sort(),
    [keys]
  );
  const uniqueBackends = useMemo(
    () => Array.from(new Set(keys.map((k) => k.backend_type || 'postgres'))).sort(),
    [keys]
  );

  const filteredKeys = useMemo(() => {
    const q = search.trim().toLowerCase();
    return keys.filter((k) => {
      if (filterClass === 'pqc' && !k.is_pqc) return false;
      if (filterClass === 'classical' && k.is_pqc) return false;
      if (hideDestroyed && k.state === 'Destroyed') return false;
      if (filterState !== 'all' && k.state !== filterState) return false;
      if (filterAlg !== 'all' && k.algorithm !== filterAlg) return false;
      if (filterBackend !== 'all' && (k.backend_type || 'postgres') !== filterBackend) return false;
      if (q) {
        const hay = `${k.name} ${k.id} ${k.algorithm} ${k.created_by || ''} ${k.description || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [keys, search, filterClass, filterState, filterAlg, filterBackend, hideDestroyed]);

  const hasActiveFilters =
    search !== '' ||
    filterClass !== 'all' ||
    filterState !== 'all' ||
    filterAlg !== 'all' ||
    filterBackend !== 'all' ||
    hideDestroyed;

  const clearFilters = () => {
    setSearch('');
    setFilterClass('all');
    setFilterState('all');
    setFilterAlg('all');
    setFilterBackend('all');
    setHideDestroyed(false);
  };

  const selectedAlgInfo = useMemo(
    () => algorithms.find((a) => a.name === selected?.algorithm),
    [algorithms, selected?.algorithm]
  );

  const canEncrypt =
    selected &&
    selected.state === 'Active' &&
    (selected.key_type === 'symmetric' || selected.key_type === 'kem' || selected.algorithm.startsWith('RSA'));
  const canSign =
    selected &&
    selected.state === 'Active' &&
    (selected.key_type === 'asymmetric' || selected.key_type === 'mac');
  const canKEM = selected && selected.state === 'Active' && selected.key_type === 'kem';

  const stateBadge = (st: ManagedKey['state']) => {
    switch (st) {
      case 'Active':
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
      case 'Deactivated':
        return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
      case 'Destroyed':
        return 'bg-red-500/15 text-red-300 border-red-500/30';
      default:
        return 'bg-slate-800 text-slate-300 border-slate-700';
    }
  };

  const fmtDate = (iso?: string) => (iso ? new Date(iso).toLocaleString() : '—');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">KMS &amp; Post-Quantum Keys (KMaaS)</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Create, rotate, inspect, and operate classical &amp; NIST FIPS 203/204 Post-Quantum keys
          </p>
        </div>
        <button
          onClick={() => setShowCreate(true)}
          className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-sm font-medium text-white flex items-center gap-2 transition"
        >
          <Plus className="w-4 h-4" />
          New Key
        </button>
      </div>

      {/* Top Search & Filter Bar */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-3.5 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search keys by name, ID, algorithm, or creator..."
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white focus:outline-none focus:border-indigo-500"
          />
        </div>

        <div className="flex gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs">
          {(['all', 'pqc', 'classical'] as const).map((f) => (
            <button
              key={f}
              onClick={() => setFilterClass(f)}
              className={`px-2.5 py-1 rounded-md capitalize transition ${
                filterClass === f ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {f === 'pqc' ? 'PQC' : f}
            </button>
          ))}
        </div>

        <select
          value={filterState}
          onChange={(e) => setFilterState(e.target.value)}
          className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
        >
          <option value="all">All States</option>
          <option value="Active">Active</option>
          <option value="Deactivated">Deactivated</option>
          <option value="Destroyed">Destroyed</option>
        </select>

        <select
          value={filterAlg}
          onChange={(e) => setFilterAlg(e.target.value)}
          className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
        >
          <option value="all">All Algorithms</option>
          {uniqueAlgs.map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </select>

        <select
          value={filterBackend}
          onChange={(e) => setFilterBackend(e.target.value)}
          className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
        >
          <option value="all">All Backends</option>
          {uniqueBackends.map((b) => (
            <option key={b} value={b}>
              {b}
            </option>
          ))}
        </select>

        <label className="flex items-center gap-1.5 text-xs text-slate-400 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={hideDestroyed}
            onChange={(e) => setHideDestroyed(e.target.checked)}
            className="rounded border-slate-700"
          />
          Hide Destroyed
        </label>

        {hasActiveFilters && (
          <button
            onClick={clearFilters}
            className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 flex items-center gap-1"
          >
            <X className="w-3 h-3" /> Reset
          </button>
        )}
      </div>

      {notice && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && (
        <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Create Key Modal */}
      {showCreate && (
        <div className="bg-slate-900 border border-indigo-500/30 rounded-2xl p-6 shadow-xl">
          <h3 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-purple-400" />
            Create Managed Cryptographic Key
          </h3>
          <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Key Name</label>
              <input
                type="text"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="prod-pqc-signing-key"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Algorithm</label>
              <select
                value={newAlg}
                onChange={(e) => setNewAlg(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white focus:outline-none focus:border-indigo-500"
              >
                <optgroup label="Post-Quantum (NIST FIPS 203 / 204)">
                  {algorithms
                    .filter((a) => a.is_pqc)
                    .map((a) => (
                      <option key={a.name} value={a.name}>
                        {a.name} — {a.standard}
                      </option>
                    ))}
                </optgroup>
                <optgroup label="Classical">
                  {algorithms
                    .filter((a) => !a.is_pqc)
                    .map((a) => (
                      <option key={a.name} value={a.name}>
                        {a.name} — {a.standard}
                      </option>
                    ))}
                </optgroup>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Storage Backend</label>
              <select
                value={newBackend}
                onChange={(e) => setNewBackend(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white focus:outline-none focus:border-indigo-500"
              >
                {backends.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.name} ({b.type})
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-3">
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Description</label>
              <input
                type="text"
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                placeholder="Optional purpose"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div className="md:col-span-3 flex justify-end gap-2 mt-2">
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 text-sm hover:bg-slate-700"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-medium"
              >
                Generate Key
              </button>
            </div>
          </form>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Key List */}
        <div className="xl:col-span-5 bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex flex-col space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
              Key Ring ({filteredKeys.length} of {keys.length})
            </span>
            <span className="text-[11px] text-slate-500">
              {keys.filter((k) => k.is_pqc && k.state === 'Active').length} active PQC
            </span>
          </div>

          {filteredKeys.length === 0 ? (
            <div className="text-center py-12 text-slate-500 text-sm">
              <KeyRound className="w-8 h-8 mx-auto mb-2 opacity-40" />
              No keys match the active filters.
            </div>
          ) : (
            <div className="space-y-2 flex-1 max-h-[calc(100vh-310px)] min-h-[360px] overflow-y-auto pr-1">
              {filteredKeys.map((k) => (
                <div
                  key={k.id}
                  onClick={() => {
                    setSelected(k);
                    resetPlayground();
                  }}
                  className={`cursor-pointer p-3.5 rounded-xl border transition ${
                    selected?.id === k.id
                      ? 'bg-indigo-500/10 border-indigo-500/40'
                      : 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-medium text-sm text-white truncate">{k.name}</span>
                      {k.is_pqc && (
                        <span className="px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/30 text-[10px] font-semibold flex items-center gap-1 shrink-0">
                          <Cpu className="w-2.5 h-2.5" /> PQC
                        </span>
                      )}
                    </div>
                    <span className={`px-2 py-0.5 rounded-full text-[11px] border ${stateBadge(k.state)}`}>
                      {k.state}
                    </span>
                  </div>
                  <div className="flex items-center justify-between mt-2 text-xs text-slate-400 font-mono">
                    <span>{k.algorithm}</span>
                    <span>
                      {k.backend_type || 'postgres'} · v{k.current_version}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Selected Key Detail + Metadata + Versions + Interactive Crypto Playground */}
        <div className="xl:col-span-7 bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          {!selected ? (
            <div className="h-full flex flex-col items-center justify-center py-16 text-slate-500 text-sm">
              Select a key from the key ring or create a new Post-Quantum key to inspect metadata and test live crypto operations.
            </div>
          ) : (
            <div className="space-y-5">
              {/* Header & Lifecycle Actions */}
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-800">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-lg font-semibold text-white">{selected.name}</h3>
                    {selected.is_pqc && (
                      <span className="px-2 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 text-xs font-medium">
                        Post-Quantum
                      </span>
                    )}
                    <span className={`px-2 py-0.5 rounded-full text-xs border ${stateBadge(selected.state)}`}>
                      {selected.state}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-xs text-slate-400 font-mono mt-1">
                    <span className="truncate">ID: {selected.id}</span>
                    <button
                      onClick={() => copyText(selected.id, 'Key ID')}
                      title="Copy Key ID"
                      className="text-indigo-400 hover:text-indigo-300"
                    >
                      <Copy className="w-3 h-3" />
                    </button>
                  </div>
                  {selected.description && (
                    <p className="text-xs text-slate-400 mt-1.5">{selected.description}</p>
                  )}
                </div>

                <div className="flex flex-wrap gap-2">
                  {selected.state !== 'Destroyed' && (
                    <button
                      onClick={() => handleRotate(selected)}
                      className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white flex items-center gap-1.5"
                    >
                      <RotateCw className="w-3.5 h-3.5" /> Rotate
                    </button>
                  )}
                  {selected.state === 'Active' && (
                    <button
                      onClick={() => handleState(selected, 'Deactivated')}
                      className="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 text-xs flex items-center gap-1.5"
                    >
                      <PauseCircle className="w-3.5 h-3.5" /> Deactivate
                    </button>
                  )}
                  {selected.state === 'Deactivated' && (
                    <button
                      onClick={() => handleState(selected, 'Active')}
                      className="px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 text-xs flex items-center gap-1.5"
                    >
                      <PlayCircle className="w-3.5 h-3.5" /> Activate
                    </button>
                  )}
                  {selected.state === 'Active' && (
                    <button
                      onClick={() => handleRequestQuorumDestroy(selected)}
                      title="Active keys require Dual-Control Quorum approval from a second admin to destroy"
                      className="px-3 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 text-xs flex items-center gap-1.5"
                    >
                      <Shield className="w-3.5 h-3.5" /> Request Quorum Destroy
                    </button>
                  )}
                  {selected.state === 'Deactivated' && (
                    <button
                      onClick={() => handleState(selected, 'Destroyed')}
                      title="Permanently destroy this deactivated key"
                      className="px-3 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 text-xs flex items-center gap-1.5"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Destroy Deactivated Key
                    </button>
                  )}
                </div>
              </div>

              {/* Stripe-Style Visual NIST / KMIP Key Lifecycle Stepper */}
              <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80">
                <div className="flex items-center justify-between gap-2">
                  {(['Pre-Active', 'Active', 'Deactivated', 'Destroyed'] as const).map((step, idx, arr) => {
                    const isCurrent = selected.state === step;
                    const activeColor =
                      step === 'Active'
                        ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50'
                        : step === 'Deactivated'
                        ? 'bg-amber-500/20 text-amber-300 border-amber-500/50'
                        : step === 'Destroyed'
                        ? 'bg-red-500/20 text-red-300 border-red-500/50'
                        : 'bg-indigo-500/20 text-indigo-300 border-indigo-500/50';
                    return (
                      <React.Fragment key={step}>
                        <div
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-medium border transition ${
                            isCurrent
                              ? `${activeColor} font-semibold`
                              : 'bg-slate-900/60 text-slate-500 border-slate-800'
                          }`}
                        >
                          {step}
                        </div>
                        {idx < arr.length - 1 && <div className="flex-1 h-px bg-slate-800" />}
                      </React.Fragment>
                    );
                  })}
                </div>
              </div>

              {/* Rich Key Specification & Metadata Grid */}
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80">
                  <div className="text-[11px] text-slate-500 flex items-center gap-1">
                    <Shield className="w-3 h-3 text-indigo-400" /> Algorithm &amp; Standard
                  </div>
                  <div className="text-xs font-mono font-semibold text-white mt-1">{selected.algorithm}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    {selectedAlgInfo?.standard || (selected.is_pqc ? 'NIST PQC' : 'Classical')} · {selected.key_type}
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80">
                  <div className="text-[11px] text-slate-500 flex items-center gap-1">
                    <Database className="w-3 h-3 text-indigo-400" /> Storage &amp; Tenant
                  </div>
                  <div className="text-xs font-mono font-semibold text-white mt-1">
                    {selected.backend_type || 'postgres'}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5 truncate">
                    tenant:{selected.tenant_id || 'default'} · origin:{selected.origin || 'internal'}
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80">
                  <div className="text-[11px] text-slate-500 flex items-center justify-between gap-1">
                    <span className="flex items-center gap-1">
                      <Clock className="w-3 h-3 text-indigo-400" /> Auto-Rotation
                    </span>
                    {selected.state !== 'Destroyed' && (
                      <select
                        value={selected.rotation_interval_days || 0}
                        onChange={(e) => handleRotationPolicy(selected, Number(e.target.value))}
                        className="px-1.5 py-0.5 bg-slate-900 border border-slate-800 rounded text-[10px] text-white"
                      >
                        <option value={0}>Manual</option>
                        <option value={30}>Every 30d</option>
                        <option value={60}>Every 60d</option>
                        <option value={90}>Every 90d</option>
                        <option value={180}>Every 180d</option>
                        <option value={365}>Every 365d</option>
                      </select>
                    )}
                  </div>
                  <div className="text-xs font-semibold text-white mt-1">
                    v{selected.current_version} · by {selected.created_by || 'system'}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    {selected.next_rotation_at
                      ? `Next auto-rotate: ${new Date(selected.next_rotation_at).toLocaleDateString()}`
                      : `Created ${fmtDate(selected.created_at)}`}
                  </div>
                </div>
              </div>

              {/* Allowed Usages + External Ref + CLI Snippet */}
              <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-slate-950/60 border border-slate-800/80">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-slate-500 flex items-center gap-1 mr-1">
                    <Tag className="w-3 h-3" /> Usages:
                  </span>
                  {(selected.usages || []).map((u) => (
                    <span
                      key={u}
                      className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 font-mono text-[10px]"
                    >
                      {u}
                    </span>
                  ))}
                  {selected.rotated_at && (
                    <span className="text-[11px] text-slate-500 ml-2">
                      Rotated: {fmtDate(selected.rotated_at)}
                    </span>
                  )}
                </div>
                <button
                  onClick={() =>
                    copyText(
                      `./cryptkeeper-cli kms ${selected.key_type === 'asymmetric' ? 'sign' : 'encrypt'} ${selected.name} "hello"`,
                      'CLI command'
                    )
                  }
                  className="text-[11px] font-mono text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
                >
                  <Copy className="w-3 h-3" /> Copy CLI
                </button>
              </div>

              {/* Crypto Playground */}
              <div className="space-y-4 pt-2 border-t border-slate-800/80">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Live Cryptographic Playground
                  </h4>
                  {selected.key_type !== 'symmetric' && selected.key_type !== 'mac' && (
                    <button
                      onClick={handleExportPublic}
                      className="text-xs text-indigo-400 hover:text-indigo-300"
                    >
                      Export Public Key
                    </button>
                  )}
                </div>

                {selected.state !== 'Active' && (
                  <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300">
                    This key is <strong>{selected.state}</strong>. Activate the key to run live encrypt/sign/KEM operations.
                  </div>
                )}

                {pubKeyB64 && (
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-[11px] text-slate-400">Public Key (Base64)</span>
                      <button
                        onClick={() => copyText(pubKeyB64, 'Public Key')}
                        className="text-[11px] text-indigo-400 flex items-center gap-1"
                      >
                        <Copy className="w-3 h-3" /> Copy
                      </button>
                    </div>
                    <div className="font-mono text-xs text-slate-300 break-all max-h-24 overflow-y-auto">
                      {pubKeyB64}
                    </div>
                  </div>
                )}

                {selected.state === 'Active' && (
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Payload / Message</label>
                    <textarea
                      rows={2}
                      value={inputText}
                      onChange={(e) => setInputText(e.target.value)}
                      className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white focus:outline-none focus:border-indigo-500"
                    />
                  </div>
                )}

                {canEncrypt && (
                  <div className="space-y-2">
                    <div className="flex gap-2">
                      <button
                        onClick={handleEncrypt}
                        className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
                      >
                        <Lock className="w-3.5 h-3.5" /> Encrypt
                      </button>
                      <button
                        onClick={handleDecrypt}
                        disabled={!ciphertext}
                        className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"
                      >
                        <Unlock className="w-3.5 h-3.5" /> Decrypt
                      </button>
                    </div>
                    {ciphertext && (
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="text-[11px] text-slate-400 mb-1">Versioned Ciphertext</div>
                        <div className="font-mono text-xs text-indigo-300 break-all max-h-24 overflow-y-auto">
                          {ciphertext}
                        </div>
                      </div>
                    )}
                    {decrypted && (
                      <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30">
                        <div className="text-[11px] text-emerald-400 mb-1">Decrypted Plaintext</div>
                        <div className="font-mono text-xs text-white">{decrypted}</div>
                      </div>
                    )}
                  </div>
                )}

                {canKEM && (
                  <div className="space-y-2 pt-2 border-t border-slate-800/80">
                    <div className="text-xs font-medium text-purple-300">
                      NIST FIPS 203 KEM Operations ({selected.algorithm})
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={handleEncapsulate}
                        className="px-3.5 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-xs font-medium text-white"
                      >
                        Encapsulate Shared Secret
                      </button>
                      <button
                        onClick={handleDecapsulate}
                        disabled={!kemCT}
                        className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white"
                      >
                        Decapsulate
                      </button>
                    </div>
                    {kemSS1 && (
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5 font-mono text-xs">
                        <div>
                          <span className="text-slate-400">Encapsulated Secret: </span>
                          <span className="text-purple-300 break-all">{kemSS1}</span>
                        </div>
                        {kemSS2 && (
                          <div>
                            <span className="text-slate-400">Decapsulated Secret: </span>
                            <span className={kemSS1 === kemSS2 ? 'text-emerald-400' : 'text-red-400'}>
                              {kemSS2} {kemSS1 === kemSS2 ? '✓ MATCH' : '✗ MISMATCH'}
                            </span>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {canSign && (
                  <div className="space-y-2">
                    <div className="flex gap-2">
                      <button
                        onClick={handleSign}
                        className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
                      >
                        <FileSignature className="w-3.5 h-3.5" /> Sign Message
                      </button>
                      <button
                        onClick={handleVerify}
                        disabled={!signature}
                        className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" /> Verify Signature
                      </button>
                    </div>
                    {signature && (
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="text-[11px] text-slate-400 mb-1">Signature (Base64)</div>
                        <div className="font-mono text-xs text-cyan-300 break-all max-h-24 overflow-y-auto">
                          {signature}
                        </div>
                      </div>
                    )}
                    {verifyResult !== null && (
                      <div
                        className={`p-3 rounded-lg border text-xs font-medium ${
                          verifyResult
                            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                            : 'bg-red-500/10 border-red-500/30 text-red-300'
                        }`}
                      >
                        {verifyResult ? '✓ Signature is cryptographically valid' : '✗ Invalid signature'}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Key Version History */}
              <div className="pt-3 border-t border-slate-800/80 space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-indigo-400" /> Key Version History ({versions.length || selected.current_version})
                </h4>
                {versions.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    Current primary version: <span className="font-mono text-slate-300">v{selected.current_version}</span>
                  </p>
                ) : (
                  <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                    {versions.map((v) => (
                      <div
                        key={v.id}
                        className="px-3 py-2 rounded-lg bg-slate-950/70 border border-slate-800/80 flex items-center justify-between text-xs"
                      >
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-white">v{v.version}</span>
                          {v.version === selected.current_version && (
                            <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 text-[10px] font-semibold">
                              PRIMARY
                            </span>
                          )}
                          <span className="text-slate-500 font-mono text-[11px]">{v.state || selected.state}</span>
                        </div>
                        <span className="text-[11px] text-slate-500">{fmtDate(v.created_at)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
