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
  Cloud,
  Server,
  Zap,
  ChevronRight,
} from 'lucide-react';
import { api } from '../api';
import { copyToClipboard } from '../utils/clipboard';
import { AlgorithmInfo, BackendInfo, ManagedKey } from '../types';
import { TablePagination } from '../components/TablePagination';
import { SlideOverDrawer } from '../components/SlideOverDrawer';
import { TagEditor } from '../components/TagEditor';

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

  // Search, Filters & Pagination
  const [search, setSearch] = useState('');
  const [filterClass, setFilterClass] = useState<'all' | 'pqc' | 'classical'>('all');
  const [filterState, setFilterState] = useState<string>('all');
  const [filterAlg, setFilterAlg] = useState<string>('all');
  const [filterBackend, setFilterBackend] = useState<string>('all');
  const [hideDestroyed, setHideDestroyed] = useState<boolean>(true);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  const [showCreate, setShowCreate] = useState(false);

  // Create form
  const [newName, setNewName] = useState('');
  const [newAlg, setNewAlg] = useState('ML-KEM-768');
  const [newBackend, setNewBackend] = useState('postgres');
  const [newKeyMode, setNewKeyMode] = useState<'local' | 'cloud-native' | 'cloud-byok'>('local');
  const [newInitialState, setNewInitialState] = useState<'Active' | 'Pre-Active'>('Active');
  const [newKeyPolicy, setNewKeyPolicy] = useState('');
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
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (!selected) {
      setVersions([]);
      return;
    }
    api
      .get<{ key: ManagedKey; versions: KeyVersionItem[] }>(`/kms/keys/${selected.id}`)
      .then((res) => setVersions(Array.isArray(res.versions) ? res.versions : []))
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
  };

  const copyText = async (val: string, label: string) => {
    const ok = await copyToClipboard(val);
    if (ok) {
      setNotice(`Copied ${label} to clipboard`);
    } else {
      setError(`Could not copy ${label} — please copy manually`);
    }
  };

  const selectedBackendObj = useMemo(
    () => backends.find((b) => b.id === newBackend) || null,
    [backends, newBackend]
  );
  const isCloudProvisionableBackend = !!selectedBackendObj && ['aws-kms', 'azure-kms', 'azure-hsm'].includes(selectedBackendObj.type);
  const isCloudCMKMode = isCloudProvisionableBackend && (newKeyMode === 'cloud-native' || newKeyMode === 'cloud-byok');

  const availableAlgorithms = useMemo(() => {
    if (!isCloudCMKMode) return algorithms;
    const allowed = new Set(
      newKeyMode === 'cloud-byok'
        ? ['AES-256-GCM']
        : selectedBackendObj?.type === 'aws-kms'
        ? ['AES-256-GCM', 'RSA-2048', 'RSA-4096', 'ECDSA-P256', 'ECDSA-P384']
        : ['RSA-2048', 'RSA-4096', 'ECDSA-P256', 'ECDSA-P384']
    );
    return algorithms.filter((a) => allowed.has(a.name));
  }, [algorithms, isCloudCMKMode, newKeyMode, selectedBackendObj]);

  const custodySummary = useMemo(() => {
    if (!selectedBackendObj || selectedBackendObj.type === 'postgres') {
      return 'Generated inside CryptKeeper · encrypted key material & metadata stored in PostgreSQL (backed by Encrypted WAL).';
    }
    if (selectedBackendObj.type === 'memory') {
      return 'Generated inside CryptKeeper · stored in ephemeral RAM only (lost on restart; never written to disk).';
    }
    if (selectedBackendObj.type === 'softhsm') {
      return 'Generated inside CryptKeeper · key material wrapped by SoftHSM2/PKCS#11 KEK and stored in PostgreSQL.';
    }
    if (newKeyMode === 'cloud-native') {
      return selectedBackendObj.type === 'aws-kms'
        ? 'Generated & held inside AWS KMS · CryptKeeper stores metadata + returned ARN in PostgreSQL and orchestrates full NIST lifecycle (Activate, Rotate, Deactivate, Destroy).'
        : 'Generated & held inside Azure Key Vault · CryptKeeper stores metadata + returned Key URL in PostgreSQL and orchestrates full NIST lifecycle.';
    }
    if (newKeyMode === 'cloud-byok') {
      return 'Generated inside CryptKeeper (256-bit) · wrapped & imported into AWS KMS via RSA-OAEP-SHA256. CryptKeeper retains an encrypted custody copy for instant kill-switch revocation.';
    }
    return `Generated inside CryptKeeper · wrapped by ${selectedBackendObj.name}'s root KEK and stored in PostgreSQL (supports Post-Quantum keys).`;
  }, [selectedBackendObj, newKeyMode]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const effectiveMode = isCloudProvisionableBackend ? newKeyMode : 'local';
      const created = await api.post<ManagedKey>('/kms/keys', {
        name: newName,
        algorithm: newAlg,
        backend_id: newBackend,
        key_mode: effectiveMode,
        initial_state: newInitialState,
        key_policy: effectiveMode !== 'local' && newKeyPolicy.trim() ? newKeyPolicy.trim() : undefined,
        description: newDesc,
      });
      setNewName('');
      setNewDesc('');
      setNewKeyPolicy('');
      setShowCreate(false);
      await load();
      setSelected(created);
      resetPlayground();
      setNotice(`Created ${created.algorithm} key "${created.name}"`);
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
      setNotice(`Submitted Dual-Control Quorum Destroy request for "${key.name}".`);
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
      const res = await api.post<{ plaintext: string }>(`/kms/keys/${selected.id}/decrypt`, { ciphertext });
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
      const res = await api.post<{ signature_b64: string }>(`/kms/keys/${selected.id}/sign`, { message: inputText });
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

  const uniqueAlgs = useMemo(() => Array.from(new Set(keys.map((k) => k.algorithm))).sort(), [keys]);
  const uniqueBackends = useMemo(() => Array.from(new Set(keys.map((k) => k.backend_type || 'postgres'))).sort(), [keys]);

  const filteredKeys = useMemo(() => {
    const q = search.trim().toLowerCase();
    return keys.filter((k) => {
      if (filterClass === 'pqc' && !k.is_pqc) return false;
      if (filterClass === 'classical' && k.is_pqc) return false;
      if (hideDestroyed && filterState !== 'Destroyed' && k.state === 'Destroyed') return false;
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

  const pagedKeys = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filteredKeys.slice(start, start + pageSize);
  }, [filteredKeys, page, pageSize]);

  const hasActiveFilters =
    search !== '' || filterClass !== 'all' || filterState !== 'all' || filterAlg !== 'all' || filterBackend !== 'all' || !hideDestroyed;

  const clearFilters = () => {
    setSearch('');
    setFilterClass('all');
    setFilterState('all');
    setFilterAlg('all');
    setFilterBackend('all');
    setHideDestroyed(true);
    setPage(1);
  };

  const kpi = useMemo(() => {
    const live = keys.filter((k) => k.state !== 'Destroyed');
    const active = live.filter((k) => k.state === 'Active');
    const pqcActive = active.filter((k) => k.is_pqc).length;
    const cloudCMK = live.filter((k) => !!k.external_ref).length;
    const autoRot = active.filter((k) => (k.rotation_interval_days || 0) > 0).length;
    return {
      totalLive: live.length,
      activeCount: active.length,
      pqcActive,
      pqcPct: active.length > 0 ? Math.round((pqcActive / active.length) * 100) : 0,
      cloudCMK,
      autoRot,
      destroyedCount: keys.length - live.length,
    };
  }, [keys]);

  const algMap = useMemo(() => {
    const m: Record<string, AlgorithmInfo> = {};
    algorithms.forEach((a) => { m[a.name] = a; });
    return m;
  }, [algorithms]);

  const keyIconMeta = (k: ManagedKey) => {
    if (k.external_ref) {
      return {
        icon: <Cloud className="w-4 h-4 text-cyan-400" />,
        box: 'bg-cyan-500/10 border-cyan-500/25',
      };
    }
    if (k.is_pqc) {
      return {
        icon: <Cpu className="w-4 h-4 text-purple-400" />,
        box: 'bg-purple-500/10 border-purple-500/25',
      };
    }
    if (k.key_type === 'asymmetric' || k.key_type === 'mac') {
      return {
        icon: <FileSignature className="w-4 h-4 text-indigo-400" />,
        box: 'bg-indigo-500/10 border-indigo-500/25',
      };
    }
    return {
      icon: <Lock className="w-4 h-4 text-emerald-400" />,
      box: 'bg-emerald-500/10 border-emerald-500/25',
    };
  };

  const backendBadge = (typ?: string) => {
    const t = typ || 'postgres';
    if (t === 'aws-kms') return { icon: <Cloud className="w-3 h-3 text-cyan-400" />, label: 'AWS KMS' };
    if (t === 'azure-kms') return { icon: <Cloud className="w-3 h-3 text-cyan-400" />, label: 'Azure KV' };
    if (t === 'azure-hsm') return { icon: <Server className="w-3 h-3 text-emerald-400" />, label: 'Azure HSM' };
    if (t === 'gcp-kms') return { icon: <Cloud className="w-3 h-3 text-cyan-400" />, label: 'GCP KMS' };
    if (t === 'softhsm') return { icon: <Server className="w-3 h-3 text-emerald-400" />, label: 'SoftHSM' };
    if (t === 'memory') return { icon: <Zap className="w-3 h-3 text-amber-400" />, label: 'In-Memory' };
    return { icon: <Database className="w-3 h-3 text-indigo-400" />, label: 'PostgreSQL' };
  };

  const selectedAlgInfo = useMemo(() => algorithms.find((a) => a.name === selected?.algorithm), [algorithms, selected?.algorithm]);
  const canEncrypt = selected && selected.state === 'Active' && (selected.key_type === 'symmetric' || selected.key_type === 'kem' || selected.algorithm.startsWith('RSA'));
  const canSign = selected && selected.state === 'Active' && (selected.key_type === 'asymmetric' || selected.key_type === 'mac');
  const canKEM = selected && selected.state === 'Active' && selected.key_type === 'kem';

  const stateDot = (st: ManagedKey['state']) => {
    switch (st) {
      case 'Active':
        return { dot: 'bg-emerald-500', pill: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' };
      case 'Deactivated':
        return { dot: 'bg-amber-500', pill: 'bg-amber-500/10 text-amber-400 border-amber-500/30' };
      case 'Destroyed':
        return { dot: 'bg-red-500', pill: 'bg-red-500/10 text-red-400 border-red-500/30' };
      default:
        return { dot: 'bg-slate-400', pill: 'bg-slate-800 text-slate-300 border-slate-700' };
    }
  };

  const fmtDate = (iso?: string) => (iso ? new Date(iso).toLocaleDateString() : '—');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">KMS &amp; Post-Quantum Keys</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Unified lifecycle management for NIST FIPS 203/204 Post-Quantum, Classical, and Cloud CMK keys
          </p>
        </div>
        <button
          onClick={() => { setError(''); setShowCreate(true); }}
          className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-2 transition"
        >
          <Plus className="w-4 h-4" />
          New Key
        </button>
      </div>

      {/* Enterprise KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Active Keys</div>
            <div className="text-2xl font-semibold text-white mt-0.5 tabular-nums">{kpi.activeCount}</div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              {kpi.totalLive} live{kpi.destroyedCount > 0 ? ` · ${kpi.destroyedCount} destroyed` : ''}
            </div>
          </div>
          <div className="w-9 h-9 rounded-xl bg-indigo-500/10 border border-indigo-500/25 flex items-center justify-center shrink-0">
            <KeyRound className="w-4 h-4 text-indigo-400" />
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Post-Quantum</div>
            <div className="text-2xl font-semibold text-white mt-0.5 tabular-nums">{kpi.pqcActive}</div>
            <div className="text-[11px] text-slate-500 mt-0.5">{kpi.pqcPct}% of active inventory</div>
          </div>
          <div className="w-9 h-9 rounded-xl bg-purple-500/10 border border-purple-500/25 flex items-center justify-center shrink-0">
            <Cpu className="w-4 h-4 text-purple-400" />
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Cloud CMK / BYOK</div>
            <div className="text-2xl font-semibold text-white mt-0.5 tabular-nums">{kpi.cloudCMK}</div>
            <div className="text-[11px] text-slate-500 mt-0.5">AWS KMS &amp; Azure Key Vault</div>
          </div>
          <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center shrink-0">
            <Cloud className="w-4 h-4 text-cyan-400" />
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Auto-Rotating</div>
            <div className="text-2xl font-semibold text-white mt-0.5 tabular-nums">{kpi.autoRot}</div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              {kpi.activeCount - kpi.autoRot} manual rotation
            </div>
          </div>
          <div className="w-9 h-9 rounded-xl bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center shrink-0">
            <RotateCw className="w-4 h-4 text-emerald-400" />
          </div>
        </div>
      </div>

      {/* Top Filter & Search Bar */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
            placeholder="Search by key name, UUID, algorithm, or creator..."
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white focus:outline-none focus:border-indigo-500"
          />
        </div>

        <div className="flex gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs">
          {(['all', 'pqc', 'classical'] as const).map((f) => (
            <button
              key={f}
              onClick={() => { setFilterClass(f); setPage(1); }}
              className={`px-2.5 py-1 rounded-md capitalize transition ${
                filterClass === f ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {f === 'pqc' ? 'PQC' : f}
            </button>
          ))}
        </div>

        <select value={filterState} onChange={(e) => { setFilterState(e.target.value); setPage(1); }} className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white">
          <option value="all">All States</option>
          <option value="Pre-Active">Pre-Active</option>
          <option value="Active">Active</option>
          <option value="Deactivated">Deactivated</option>
          <option value="Compromised">Compromised</option>
          <option value="Destroyed">Destroyed</option>
        </select>

        <select value={filterAlg} onChange={(e) => { setFilterAlg(e.target.value); setPage(1); }} className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white">
          <option value="all">All Algorithms</option>
          {uniqueAlgs.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>

        <select value={filterBackend} onChange={(e) => { setFilterBackend(e.target.value); setPage(1); }} className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white">
          <option value="all">All Backends</option>
          {uniqueBackends.map((b) => <option key={b} value={b}>{b}</option>)}
        </select>

        <label className="flex items-center gap-1.5 text-xs text-slate-400 cursor-pointer select-none px-1">
          <input type="checkbox" checked={hideDestroyed} onChange={(e) => { setHideDestroyed(e.target.checked); setPage(1); }} className="rounded border-slate-700" />
          Hide Destroyed
        </label>

        {hasActiveFilters && (
          <button onClick={clearFilters} className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 flex items-center gap-1">
            <X className="w-3 h-3" /> Reset
          </button>
        )}
      </div>

      {notice && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" /> <span>{notice}</span>
        </div>
      )}
      {error && (
        <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" /> <span>{error}</span>
        </div>
      )}

      {/* Create Key Slide-Over Drawer */}
      <SlideOverDrawer
        open={showCreate}
        onClose={() => setShowCreate(false)}
        title="Create Managed Cryptographic Key"
        subtitle="Generate a Post-Quantum, Classical, or Cloud CMK key with full NIST lifecycle control"
      >
        <form onSubmit={handleCreate} className="space-y-5">
          {error && (
            <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" /> <span>{error}</span>
            </div>
          )}

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-300">
              Key Name <span className="text-red-400">*</span>
            </label>
            <input type="text" required value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="prod-pqc-signing-key" className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none" />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-300">Target Storage Backend</label>
              <select
                value={newBackend}
                onChange={(e) => {
                  const id = e.target.value;
                  setNewBackend(id);
                  const bk = backends.find((b) => b.id === id);
                  if (bk && ['aws-kms', 'azure-kms', 'azure-hsm'].includes(bk.type)) {
                    setNewKeyMode('cloud-native');
                    setNewAlg(bk.type === 'aws-kms' ? 'AES-256-GCM' : 'RSA-2048');
                  } else {
                    setNewKeyMode('local');
                  }
                }}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none"
              >
                {backends.map((b) => <option key={b.id} value={b.id}>{b.name} ({b.type})</option>)}
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-300">Algorithm</label>
              <select value={newAlg} onChange={(e) => setNewAlg(e.target.value)} className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none">
                {availableAlgorithms.some((a) => a.is_pqc) && (
                  <optgroup label="Post-Quantum (NIST FIPS 203 / 204)">
                    {availableAlgorithms.filter((a) => a.is_pqc).map((a) => <option key={a.name} value={a.name}>{a.name} — {a.standard}</option>)}
                  </optgroup>
                )}
                <optgroup label={isCloudCMKMode ? 'Cloud CMK Supported Algorithms' : 'Classical'}>
                  {availableAlgorithms.filter((a) => !a.is_pqc).map((a) => <option key={a.name} value={a.name}>{a.name} — {a.standard}</option>)}
                </optgroup>
              </select>
            </div>
          </div>

          {isCloudProvisionableBackend && (
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-300">Key Custody / Provisioning Mode</label>
              <select
                value={newKeyMode}
                onChange={(e) => {
                  const m = e.target.value as 'local' | 'cloud-native' | 'cloud-byok';
                  setNewKeyMode(m);
                  if (m === 'cloud-byok') setNewAlg('AES-256-GCM');
                  else if (m === 'cloud-native') setNewAlg(selectedBackendObj?.type === 'aws-kms' ? 'AES-256-GCM' : 'RSA-2048');
                }}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none"
              >
                <option value="cloud-native">Cloud-Native CMK (Generated in Cloud, ARN/URL returned)</option>
                {selectedBackendObj?.type === 'aws-kms' && (
                  <option value="cloud-byok">Cloud BYOK (Generated in CryptKeeper, Imported + Kill-Switch)</option>
                )}
                <option value="local">Local Key (Wrapped by Cloud KEK, stored in Postgres)</option>
              </select>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-300">Initial Lifecycle State</label>
              <select value={newInitialState} onChange={(e) => setNewInitialState(e.target.value as 'Active' | 'Pre-Active')} className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none">
                <option value="Active">Active (Ready immediately)</option>
                <option value="Pre-Active">Pre-Active (Created disabled)</option>
              </select>
            </div>
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-300">Description (Optional)</label>
              <input type="text" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} placeholder="e.g. S3 prod-analytics bucket CMK" className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-sm text-white outline-none" />
            </div>
          </div>

          {isCloudCMKMode && selectedBackendObj?.type === 'aws-kms' && (
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-300">Optional Cloud Key Policy JSON (AWS KMS)</label>
              <textarea rows={3} value={newKeyPolicy} onChange={(e) => setNewKeyPolicy(e.target.value)} placeholder='Optional override for backend default_key_policy (e.g. S3 bucket policy grant)' className="w-full px-3 py-2 bg-slate-950 border border-slate-800 focus:border-indigo-500 rounded-lg text-xs font-mono text-white outline-none" />
            </div>
          )}

          <div className="px-3.5 py-3 rounded-xl bg-slate-950/70 border border-slate-800 text-xs text-slate-300 flex items-start gap-2.5">
            <Database className="w-4 h-4 text-indigo-400 shrink-0 mt-0.5" />
            <div className="leading-relaxed">
              <span className="font-semibold text-white">Key Custody: </span>
              {custodySummary}
              {!backends.some((b) => ['aws-kms', 'azure-kms', 'azure-hsm'].includes(b.type)) && (
                <span className="text-slate-400"> To provision AWS KMS or Azure Key Vault CMKs, add a cloud backend under <strong>Storage Backends</strong> first.</span>
              )}
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
            <button type="button" onClick={() => setShowCreate(false)} className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 text-xs font-medium hover:bg-slate-700">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium inline-flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5" /> Generate Key
            </button>
          </div>
        </form>
      </SlideOverDrawer>

      {/* Enterprise Full-Width Paginated Data Table */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-2xl overflow-hidden">
        {filteredKeys.length === 0 ? (
          <div className="text-center py-16 text-slate-500 text-sm">
            <KeyRound className="w-8 h-8 mx-auto mb-2 opacity-40" />
            No keys match the active filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800/90 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="py-3.5 px-5">Key Name</th>
                  <th className="py-3.5 px-4">Algorithm</th>
                  <th className="py-3.5 px-4">Backend</th>
                  <th className="py-3.5 px-4">Version</th>
                  <th className="py-3.5 px-4">Rotation</th>
                  <th className="py-3.5 px-4">Status</th>
                  <th className="py-3.5 px-5 text-right">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-sm">
                {pagedKeys.map((k) => {
                  const st = stateDot(k.state);
                  const ki = keyIconMeta(k);
                  const bk = backendBadge(k.backend_type);
                  const aInfo = algMap[k.algorithm];
                  const tagCount = k.tags ? Object.keys(k.tags).length : 0;
                  return (
                    <tr
                      key={k.id}
                      onClick={() => {
                        setSelected(k);
                        resetPlayground();
                      }}
                      className={`group cursor-pointer transition ${
                        selected?.id === k.id ? 'bg-indigo-500/10' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-3.5 px-5">
                        <div className="flex items-center gap-3">
                          <div className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 ${ki.box}`}>
                            {ki.icon}
                          </div>
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-semibold text-white truncate">{k.name}</span>
                              {k.is_pqc && (
                                <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-semibold inline-flex items-center gap-1">
                                  <Cpu className="w-2.5 h-2.5" /> PQC
                                </span>
                              )}
                              {k.external_ref && (
                                <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[10px] font-semibold inline-flex items-center gap-1">
                                  <Cloud className="w-2.5 h-2.5" />
                                  {k.key_mode === 'cloud-byok' ? 'BYOK CMK' : 'CLOUD CMK'}
                                </span>
                              )}
                              {tagCount > 0 && (
                                <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 text-[10px] inline-flex items-center gap-0.5">
                                  <Tag className="w-2.5 h-2.5" /> {tagCount}
                                </span>
                              )}
                            </div>
                            <div className="flex items-center gap-1.5 mt-0.5">
                              <span className="text-[11px] font-mono text-slate-500">{k.id.slice(0, 18)}…</span>
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  copyText(k.id, `key ID for ${k.name}`);
                                }}
                                title="Copy Key UUID"
                                className="opacity-0 group-hover:opacity-100 text-slate-500 hover:text-indigo-400 transition p-0.5"
                              >
                                <Copy className="w-3 h-3" />
                              </button>
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="text-xs font-semibold text-slate-200">{k.algorithm}</div>
                        <div className="text-[11px] text-slate-500 capitalize">
                          {aInfo ? aInfo.standard : k.key_type}
                        </div>
                      </td>
                      <td className="py-3.5 px-4">
                        <span className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300">
                          {bk.icon}
                          <span>{bk.label}</span>
                        </span>
                      </td>
                      <td className="py-3.5 px-4">
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-800/80 text-slate-300 text-xs font-medium tabular-nums">
                          <Layers className="w-3 h-3 text-slate-400" />
                          v{k.current_version}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-xs">
                        {k.rotation_interval_days ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/10 text-emerald-300 border border-emerald-500/25 font-medium">
                            <RotateCw className="w-3 h-3" />
                            Every {k.rotation_interval_days}d
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-slate-500">
                            <Clock className="w-3 h-3" /> Manual
                          </span>
                        )}
                      </td>
                      <td className="py-3.5 px-4">
                        <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border ${st.pill}`}>
                          <span className={`w-1.5 h-1.5 rounded-full ${st.dot}`} />
                          {k.state}
                        </span>
                      </td>
                      <td className="py-3.5 px-5 text-right text-xs text-slate-500">
                        <div className="inline-flex items-center gap-1.5">
                          <span className="tabular-nums">{fmtDate(k.created_at)}</span>
                          <ChevronRight className="w-3.5 h-3.5 text-slate-600 group-hover:text-indigo-400 transition" />
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <TablePagination
          total={filteredKeys.length}
          page={page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
        />
      </div>

      {/* Slide-Over Key Object Detail Drawer */}
      <SlideOverDrawer
        open={!!selected}
        onClose={() => setSelected(null)}
        title={selected?.name || ''}
        subtitle={selected ? `ID: ${selected.id} · ${selected.algorithm} · v${selected.current_version}` : ''}
        headerExtra={
          selected && (
            <>
              {selected.is_pqc && (
                <span className="px-2 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 text-xs font-medium">
                  Post-Quantum
                </span>
              )}
              <span className={`px-2 py-0.5 rounded-full text-xs border ${stateDot(selected.state).pill}`}>
                {selected.state}
              </span>
            </>
          )
        }
      >
        {selected && (
          <>
            {error && (
              <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-400">
                {error}
              </div>
            )}
            {notice && (
              <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-400">
                {notice}
              </div>
            )}
            {selected.external_ref && (
              <div className="p-3.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-cyan-300">
                    Cloud CMK Reference ({selected.backend_type} · {selected.key_mode || 'cloud-native'})
                  </span>
                  <button
                    onClick={() => copyText(selected.external_ref!, 'Cloud Key ARN / URL')}
                    className="px-2.5 py-1 rounded-md bg-indigo-600 hover:bg-indigo-500 text-[11px] font-medium text-white flex items-center gap-1"
                  >
                    <Copy className="w-3 h-3" /> Copy ARN / URL
                  </button>
                </div>
                <code className="block font-mono text-xs text-white break-all">{selected.external_ref}</code>
                {(selected.external_alias || selected.cloud_region) && (
                  <div className="text-[11px] text-slate-400 flex flex-wrap gap-3">
                    {selected.external_alias && <span>Alias: <strong className="text-slate-200">{selected.external_alias}</strong></span>}
                    {selected.cloud_region && <span>Region / Vault: <strong className="text-slate-200">{selected.cloud_region}</strong></span>}
                  </div>
                )}
              </div>
            )}
            {/* Lifecycle Actions */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap gap-2">
                {selected.state !== 'Destroyed' && (
                  <button onClick={() => handleRotate(selected)} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white flex items-center gap-1.5">
                    <RotateCw className="w-3.5 h-3.5" /> Rotate
                  </button>
                )}
                {selected.state === 'Active' && (
                  <button onClick={() => handleState(selected, 'Deactivated')} className="px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 text-xs flex items-center gap-1.5">
                    <PauseCircle className="w-3.5 h-3.5" /> Deactivate
                  </button>
                )}
                {(selected.state === 'Deactivated' || selected.state === 'Pre-Active') && (
                  <button onClick={() => handleState(selected, 'Active')} className="px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 text-xs flex items-center gap-1.5">
                    <PlayCircle className="w-3.5 h-3.5" /> Activate
                  </button>
                )}
                {selected.state === 'Active' && (
                  <button onClick={() => handleRequestQuorumDestroy(selected)} className="px-3 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 text-xs flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5" /> Request Quorum Destroy
                  </button>
                )}
                {selected.state === 'Deactivated' && (
                  <button
                    onClick={() => {
                      if (window.confirm(`Permanently destroy key "${selected.name}"? This cannot be undone.`)) {
                        handleState(selected, 'Destroyed');
                      }
                    }}
                    className="px-3 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 text-xs flex items-center gap-1.5"
                  >
                    <Trash2 className="w-3.5 h-3.5" /> Destroy Deactivated Key
                  </button>
                )}
              </div>
              <button onClick={() => copyText(selected.id, 'Key ID')} className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1">
                <Copy className="w-3.5 h-3.5" /> Copy ID
              </button>
            </div>

            {/* Visual Key Lifecycle Stepper */}
            <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80">
              <div className="flex items-center justify-between gap-2">
                {(['Pre-Active', 'Active', 'Deactivated', 'Destroyed'] as const).map((step, idx, arr) => {
                  const isCurrent = selected.state === step;
                  return (
                    <React.Fragment key={step}>
                      <div className={`px-2.5 py-1 rounded-lg text-[11px] font-medium border ${isCurrent ? `${stateDot(step).pill} font-semibold` : 'bg-slate-900/60 text-slate-500 border-slate-800'}`}>
                        {step}
                      </div>
                      {idx < arr.length - 1 && <div className="flex-1 h-px bg-slate-800" />}
                    </React.Fragment>
                  );
                })}
              </div>
            </div>

            {/* Metadata Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80">
                <div className="text-[11px] text-slate-500 flex items-center gap-1"><Shield className="w-3 h-3 text-indigo-400" /> Algorithm</div>
                <div className="text-xs font-semibold text-white mt-1">{selected.algorithm}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">{selectedAlgInfo?.standard || selected.key_type}</div>
              </div>
              <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80">
                <div className="text-[11px] text-slate-500 flex items-center gap-1"><Database className="w-3 h-3 text-indigo-400" /> Storage</div>
                <div className="text-xs font-semibold text-white mt-1">{selected.backend_type || 'postgres'}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">tenant:{selected.tenant_id || 'default'} · {selected.origin || 'internal'}</div>
              </div>
              <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80">
                <div className="text-[11px] text-slate-500 flex items-center justify-between">
                  <span className="flex items-center gap-1"><Clock className="w-3 h-3 text-indigo-400" /> Auto-Rotate</span>
                  {selected.state !== 'Destroyed' && (
                    <select value={selected.rotation_interval_days || 0} onChange={(e) => handleRotationPolicy(selected, Number(e.target.value))} className="px-1.5 py-0.5 bg-slate-900 border border-slate-800 rounded text-[10px] text-white">
                      <option value={0}>Manual</option>
                      <option value={30}>30d</option>
                      <option value={60}>60d</option>
                      <option value={90}>90d</option>
                      <option value={180}>180d</option>
                      <option value={365}>365d</option>
                    </select>
                  )}
                </div>
                <div className="text-xs font-semibold text-white mt-1">v{selected.current_version} · {selected.created_by || 'system'}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">{selected.next_rotation_at ? `Next: ${fmtDate(selected.next_rotation_at)}` : `Created ${fmtDate(selected.created_at)}`}</div>
              </div>
            </div>

            <TagEditor
              tags={selected.tags || {}}
              onSave={async (nextTags) => {
                setError('');
                try {
                  const updated = await api.put<ManagedKey>(`/kms/keys/${selected.id}/tags`, { tags: nextTags });
                  setSelected(updated);
                  setNotice('Updated enterprise metadata tags');
                  await load();
                } catch (err) {
                  setError(err instanceof Error ? err.message : 'Failed to update tags');
                }
              }}
            />

            {/* Usages */}
            <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-slate-950/60 border border-slate-800/80">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-slate-500 flex items-center gap-1 mr-1"><Tag className="w-3 h-3" /> Usages:</span>
                {(selected.usages || []).map((u) => (
                  <span key={u} className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 text-[11px]">{u}</span>
                ))}
              </div>
              <button onClick={() => copyText(`./cryptkeeper-cli kms ${selected.key_type === 'asymmetric' ? 'sign' : 'encrypt'} ${selected.name} "hello"`, 'CLI command')} className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1">
                <Copy className="w-3 h-3" /> Copy CLI
              </button>
            </div>

            {/* Live Crypto Playground */}
            <div className="space-y-3 pt-3 border-t border-slate-800">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Live Cryptographic Playground</h4>
                {selected.key_type !== 'symmetric' && selected.key_type !== 'mac' && (
                  <button onClick={handleExportPublic} className="text-xs text-indigo-400 hover:text-indigo-300">Export Public Key</button>
                )}
              </div>

              {selected.state !== 'Active' && (
                <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300">
                  This key is <strong>{selected.state}</strong>. Activate the key to run live crypto operations.
                </div>
              )}

              {pubKeyB64 && (
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="flex justify-between mb-1"><span className="text-[11px] text-slate-400">Public Key (Base64)</span><button onClick={() => copyText(pubKeyB64, 'Public Key')} className="text-[11px] text-indigo-400">Copy</button></div>
                  <pre className="font-mono text-xs text-slate-300 break-all whitespace-pre-wrap max-h-24 overflow-y-auto">{pubKeyB64}</pre>
                </div>
              )}

              {selected.state === 'Active' && (
                <textarea rows={2} value={inputText} onChange={(e) => setInputText(e.target.value)} className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white" />
              )}

              {canEncrypt && (
                <div className="space-y-2">
                  <div className="flex gap-2">
                    <button onClick={handleEncrypt} className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"><Lock className="w-3.5 h-3.5" /> Encrypt</button>
                    <button onClick={handleDecrypt} disabled={!ciphertext} className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"><Unlock className="w-3.5 h-3.5" /> Decrypt</button>
                  </div>
                  {ciphertext && <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-indigo-300 break-all whitespace-pre-wrap">{ciphertext}</pre>}
                  {decrypted && <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">Decrypted: <span className="font-semibold text-white">{decrypted}</span></div>}
                </div>
              )}

              {canKEM && (
                <div className="space-y-2 pt-2 border-t border-slate-800/80">
                  <div className="flex gap-2">
                    <button onClick={handleEncapsulate} className="px-3.5 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-xs font-medium text-white">Encapsulate Shared Secret</button>
                    <button onClick={handleDecapsulate} disabled={!kemCT} className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white">Decapsulate</button>
                  </div>
                  {kemSS1 && (
                    <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-slate-300 break-all whitespace-pre-wrap">
                      Encapsulated: {kemSS1}{kemSS2 ? `\nDecapsulated: ${kemSS2} (${kemSS1 === kemSS2 ? 'MATCH ✓' : 'MISMATCH'})` : ''}
                    </pre>
                  )}
                </div>
              )}

              {canSign && (
                <div className="space-y-2">
                  <div className="flex gap-2">
                    <button onClick={handleSign} className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"><FileSignature className="w-3.5 h-3.5" /> Sign Message</button>
                    <button onClick={handleVerify} disabled={!signature} className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5" /> Verify Signature</button>
                  </div>
                  {signature && <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-cyan-300 break-all whitespace-pre-wrap max-h-24 overflow-y-auto">{signature}</pre>}
                  {verifyResult !== null && (
                    <div className={`p-3 rounded-lg border text-xs font-medium ${verifyResult ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' : 'bg-red-500/10 border-red-500/30 text-red-300'}`}>
                      {verifyResult ? '✓ Signature is cryptographically valid' : '✗ Invalid signature'}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Key Version History */}
            <div className="pt-3 border-t border-slate-800 space-y-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-indigo-400" /> Key Version History ({versions.length || selected.current_version})
              </h4>
              <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-xl overflow-hidden">
                {versions.map((v) => (
                  <div key={v.id} className="px-3.5 py-2.5 bg-slate-950/60 flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white">v{v.version}</span>
                      {v.version === selected.current_version && (
                        <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 text-[10px] font-semibold">PRIMARY</span>
                      )}
                      <span className="text-slate-400">{v.state || selected.state}</span>
                    </div>
                    <span className="text-slate-500">{new Date(v.created_at).toLocaleString()}</span>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </SlideOverDrawer>
    </div>
  );
};
