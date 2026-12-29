import React, { useEffect, useState } from 'react';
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
} from 'lucide-react';
import { api } from '../api';
import { AlgorithmInfo, BackendInfo, ManagedKey } from '../types';

export const KmsPage: React.FC = () => {
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [algorithms, setAlgorithms] = useState<AlgorithmInfo[]>([]);
  const [backends, setBackends] = useState<BackendInfo[]>([]);
  const [selected, setSelected] = useState<ManagedKey | null>(null);
  const [filter, setFilter] = useState<'all' | 'pqc' | 'classical'>('all');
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

  const filteredKeys = keys.filter((k) => {
    if (filter === 'pqc') return k.is_pqc;
    if (filter === 'classical') return !k.is_pqc;
    return true;
  });

  const canEncrypt = selected && (selected.key_type === 'symmetric' || selected.key_type === 'kem' || selected.algorithm.startsWith('RSA'));
  const canSign = selected && (selected.key_type === 'asymmetric' || selected.key_type === 'mac');
  const canKEM = selected && selected.key_type === 'kem';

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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">KMS &amp; Post-Quantum Keys (KMaaS)</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Create, rotate, and operate classical &amp; NIST FIPS 203/204 Post-Quantum keys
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
                  {algorithms.filter((a) => a.is_pqc).map((a) => (
                    <option key={a.name} value={a.name}>
                      {a.name} — {a.standard}
                    </option>
                  ))}
                </optgroup>
                <optgroup label="Classical">
                  {algorithms.filter((a) => !a.is_pqc).map((a) => (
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
        <div className="xl:col-span-5 bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
              Key Ring ({filteredKeys.length})
            </span>
            <div className="flex gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs">
              {(['all', 'pqc', 'classical'] as const).map((f) => (
                <button
                  key={f}
                  onClick={() => setFilter(f)}
                  className={`px-2.5 py-1 rounded-md capitalize transition ${
                    filter === f ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>

          {filteredKeys.length === 0 ? (
            <div className="text-center py-12 text-slate-500 text-sm">
              <KeyRound className="w-8 h-8 mx-auto mb-2 opacity-40" />
              No keys match this filter.
            </div>
          ) : (
            <div className="space-y-2 max-h-[540px] overflow-y-auto pr-1">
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
                    <span>{k.backend_type || 'postgres'} · v{k.current_version}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Selected Key Detail + Interactive Crypto Playground */}
        <div className="xl:col-span-7 bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          {!selected ? (
            <div className="h-full flex flex-col items-center justify-center py-16 text-slate-500 text-sm">
              Select a key from the key ring or create a new Post-Quantum key to test live crypto operations.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-800">
                <div>
                  <div className="flex items-center gap-2">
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
                  <p className="text-xs text-slate-400 font-mono mt-1">
                    ID: {selected.id} · {selected.algorithm} · v{selected.current_version}
                  </p>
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
                  {selected.state !== 'Destroyed' && (
                    <button
                      onClick={() => handleState(selected, 'Destroyed')}
                      className="px-3 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 text-xs flex items-center gap-1.5"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Destroy
                    </button>
                  )}
                </div>
              </div>

              {/* Crypto Playground */}
              <div className="space-y-4">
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

                {pubKeyB64 && (
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-[11px] text-slate-400 mb-1">Public Key (Base64)</div>
                    <div className="font-mono text-xs text-slate-300 break-all max-h-24 overflow-y-auto">
                      {pubKeyB64}
                    </div>
                  </div>
                )}

                <div>
                  <label className="block text-xs text-slate-400 mb-1">Payload / Message</label>
                  <textarea
                    rows={2}
                    value={inputText}
                    onChange={(e) => setInputText(e.target.value)}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white focus:outline-none focus:border-indigo-500"
                  />
                </div>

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
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
