import React, { useEffect, useState } from 'react';
import {
  Shuffle,
  Plus,
  Trash2,
  Lock,
  Unlock,
  CheckCircle2,
  AlertCircle,
  KeyRound,
  FileJson,
  Sparkles,
  Fingerprint,
} from 'lucide-react';
import { api } from '../api';
import { ManagedKey } from '../types';

interface TemplateSpec {
  id: string;
  name: string;
  alphabet: string;
  example: string;
  description: string;
  keep_first?: number;
  keep_last?: number;
}

interface Transformation {
  id: string;
  name: string;
  type: 'fpe' | 'blind-index' | 'masking' | 'tokenization';
  algorithm?: string;
  key_id?: string;
  key_name?: string;
  template: string;
  masking_char?: string;
  keep_first: number;
  keep_last: number;
  convergent: boolean;
  ttl_seconds: number;
  created_at: string;
}

export const TransformPage: React.FC = () => {
  const [subTab, setSubTab] = useState<'rules' | 'json' | 'llm'>('rules');
  const [list, setList] = useState<Transformation[]>([]);
  const [templates, setTemplates] = useState<TemplateSpec[]>([]);
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [selected, setSelected] = useState<Transformation | null>(null);
  const [showCreate, setShowCreate] = useState(false);

  // Create form
  const [name, setName] = useState('');
  const [modeKey, setModeKey] = useState<'fpe-ff1' | 'fpe-ff3-1' | 'blind-index' | 'tokenization' | 'masking'>('fpe-ff1');
  const [keyId, setKeyId] = useState('');
  const [template, setTemplate] = useState('credit-card-bin');
  const [keepFirst, setKeepFirst] = useState(6);
  const [keepLast, setKeepLast] = useState(4);
  const [convergent, setConvergent] = useState(true);
  const [ttlSeconds, setTtlSeconds] = useState(0);

  // Rule Playground
  const [inputVal, setInputVal] = useState('4532-0151-1283-0366');
  const [tweakVal, setTweakVal] = useState('');
  const [encodedVal, setEncodedVal] = useState('');
  const [decodedVal, setDecodedVal] = useState('');

  // Batch / JSON Playground
  const [jsonInput, setJsonInput] = useState(
    JSON.stringify(
      {
        customer: { name: 'Alice Chen', email: 'alice@acme.io', ssn: '123-45-6789' },
        payment: { card: '4532-0151-1283-0366', currency: 'USD' },
      },
      null,
      2
    )
  );
  const [jsonFieldPath, setJsonFieldPath] = useState('payment.card');
  const [jsonTransName, setJsonTransName] = useState('');
  const [jsonOutput, setJsonOutput] = useState('');

  // LLM PII Redaction Gateway
  const [llmKeyId, setLlmKeyId] = useState('');
  const [llmTtl, setLlmTtl] = useState(3600);
  const [llmInput, setLlmInput] = useState(
    'Please refund card 4532-0151-1283-0366 for Alice Chen (SSN 123-45-6789, email alice@acme.io, phone 555-867-5309).'
  );
  const [llmRedacted, setLlmRedacted] = useState('');
  const [llmEntities, setLlmEntities] = useState<{ type: string; token: string }[]>([]);
  const [llmRehydrated, setLlmRehydrated] = useState('');

  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const [tr, tpl, k] = await Promise.all([
      api.get<Transformation[]>('/transform/transformations').catch(() => []),
      api.get<TemplateSpec[]>('/transform/templates').catch(() => []),
      api.get<ManagedKey[]>('/kms/keys').catch(() => []),
    ]);
    const trList = Array.isArray(tr) ? tr : [];
    const kList = Array.isArray(k) ? k : [];
    setList(trList);
    setTemplates(Array.isArray(tpl) ? tpl : []);
    setKeys(kList);
    if (!keyId && kList.length > 0) setKeyId(kList[0].id);
    if (!llmKeyId && kList.length > 0) setLlmKeyId(kList[0].id);
    if (!selected && trList.length > 0) setSelected(trList[0]);
    if (!jsonTransName && trList.length > 0) setJsonTransName(trList[0].name);
  };

  useEffect(() => {
    load();
  }, []);

  const handleTemplateChange = (tplId: string) => {
    setTemplate(tplId);
    const tpl = templates.find((t) => t.id === tplId);
    if (tpl) {
      setKeepFirst(tpl.keep_first ?? 0);
      setKeepLast(tpl.keep_last ?? (modeKey === 'masking' ? 4 : 0));
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    const type =
      modeKey === 'fpe-ff1' || modeKey === 'fpe-ff3-1'
        ? 'fpe'
        : modeKey;
    const algorithm =
      modeKey === 'fpe-ff1' ? 'ff1' : modeKey === 'fpe-ff3-1' ? 'ff3-1' : '';
    try {
      const created = await api.post<Transformation>('/transform/transformations', {
        name,
        type,
        algorithm,
        key_id: type === 'masking' ? '' : keyId,
        template,
        keep_first: type === 'fpe' || type === 'masking' ? keepFirst : 0,
        keep_last: type === 'fpe' || type === 'masking' ? keepLast : 0,
        convergent: type === 'tokenization' ? convergent : false,
        ttl_seconds: type === 'tokenization' ? ttlSeconds : 0,
      });
      setName('');
      setShowCreate(false);
      setNotice(`Created ${created.type.toUpperCase()}${created.algorithm ? ` (${created.algorithm.toUpperCase()})` : ''} transformation "${created.name}"`);
      await load();
      setSelected(created);
      const tpl = templates.find((t) => t.id === created.template);
      if (tpl) setInputVal(tpl.example);
      setEncodedVal('');
      setDecodedVal('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create transformation');
    }
  };

  const handleDelete = async (id: string) => {
    await api.del(`/transform/transformations/${id}`);
    if (selected?.id === id) setSelected(null);
    await load();
  };

  const handleEncode = async () => {
    if (!selected) return;
    setError('');
    try {
      const res = await api.post<{ encoded_value: string }>('/transform/encode', {
        transformation: selected.id,
        value: inputVal,
        tweak: tweakVal,
      });
      setEncodedVal(res.encoded_value);
      setDecodedVal('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Encode failed');
    }
  };

  const handleDecode = async () => {
    if (!selected || !encodedVal) return;
    setError('');
    try {
      const res = await api.post<{ decoded_value: string }>('/transform/decode', {
        transformation: selected.id,
        value: encodedVal,
        tweak: tweakVal,
      });
      setDecodedVal(res.decoded_value);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decode failed');
    }
  };

  const handleJsonTransform = async (decode: boolean) => {
    setError('');
    try {
      const parsed = JSON.parse(decode && jsonOutput ? jsonOutput : jsonInput);
      const res = await api.post<{ document: Record<string, unknown> }>('/transform/json', {
        document: parsed,
        field_rules: { [jsonFieldPath]: jsonTransName },
        decode,
      });
      setJsonOutput(JSON.stringify(res.document, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JSON transform failed');
    }
  };

  const handleRedact = async () => {
    setError('');
    try {
      const res = await api.post<{ redacted_text: string; entities: { type: string; token: string }[] }>(
        '/transform/redact',
        { key_id: llmKeyId, text: llmInput, ttl_seconds: llmTtl }
      );
      setLlmRedacted(res.redacted_text);
      setLlmEntities(res.entities || []);
      setLlmRehydrated('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Redaction failed');
    }
  };

  const handleRehydrate = async () => {
    if (!llmRedacted) return;
    setError('');
    try {
      const res = await api.post<{ rehydrated_text: string }>('/transform/rehydrate', {
        key_id: llmKeyId,
        text: llmRedacted,
      });
      setLlmRehydrated(res.rehydrated_text);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rehydration failed');
    }
  };

  const modeBadge = (t: Transformation) => {
    if (t.type === 'fpe') return `FPE · ${(t.algorithm || 'ff1').toUpperCase()}`;
    if (t.type === 'blind-index') return 'BLIND INDEX';
    if (t.type === 'tokenization') return t.convergent ? 'TOKEN · CONVERGENT' : 'TOKENIZATION';
    return 'MASKING';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Transform Engine</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            NIST SP 800-38G FF1 FPE, Blind Indexing, Convergent/TTL Tokenization, JSON Field Transform &amp; LLM PII Redaction
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="flex bg-slate-900 border border-slate-800 rounded-xl p-1 text-xs">
            <button
              onClick={() => setSubTab('rules')}
              className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition ${
                subTab === 'rules' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              <Shuffle className="w-3.5 h-3.5" /> Rules &amp; FPE
            </button>
            <button
              onClick={() => setSubTab('json')}
              className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition ${
                subTab === 'json' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              <FileJson className="w-3.5 h-3.5" /> JSON / Batch
            </button>
            <button
              onClick={() => setSubTab('llm')}
              className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition ${
                subTab === 'llm' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              <Sparkles className="w-3.5 h-3.5" /> LLM PII Guard
            </button>
          </div>
          {subTab === 'rules' && (
            <button
              onClick={() => setShowCreate((v) => !v)}
              className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> New Transformation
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

      {subTab === 'rules' && (
        <>
          {showCreate && (
            <form
              onSubmit={handleCreate}
              className="bg-slate-900 border border-indigo-500/30 rounded-2xl p-5 grid grid-cols-1 md:grid-cols-4 gap-4"
            >
              <div>
                <label className="block text-xs text-slate-400 mb-1">Transformation Name</label>
                <input
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="ccn-ff1-pci"
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Mode &amp; Algorithm</label>
                <select
                  value={modeKey}
                  onChange={(e) => setModeKey(e.target.value as typeof modeKey)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                >
                  <option value="fpe-ff1">FPE — NIST FF1 (Recommended)</option>
                  <option value="blind-index">Blind Index (Deterministic HMAC)</option>
                  <option value="tokenization">Tokenization (Reversible Vault)</option>
                  <option value="masking">Masking (One-Way Redaction)</option>
                  <option value="fpe-ff3-1">FPE — FF3-1 (Legacy / Deprecated)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Template</label>
                <select
                  value={template}
                  onChange={(e) => handleTemplateChange(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                >
                  {templates.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>

              {modeKey !== 'masking' ? (
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Backing KMS Key</label>
                  <select
                    value={keyId}
                    onChange={(e) => setKeyId(e.target.value)}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                  >
                    {keys.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.name} ({k.algorithm})
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <div className="flex gap-2">
                  <div className="flex-1">
                    <label className="block text-xs text-slate-400 mb-1">Keep First</label>
                    <input
                      type="number"
                      min={0}
                      max={8}
                      value={keepFirst}
                      onChange={(e) => setKeepFirst(Number(e.target.value))}
                      className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                    />
                  </div>
                  <div className="flex-1">
                    <label className="block text-xs text-slate-400 mb-1">Keep Last</label>
                    <input
                      type="number"
                      min={0}
                      max={8}
                      value={keepLast}
                      onChange={(e) => setKeepLast(Number(e.target.value))}
                      className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                    />
                  </div>
                </div>
              )}

              {(modeKey === 'fpe-ff1' || modeKey === 'fpe-ff3-1') && (
                <>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Preserve Prefix (e.g. 6 for Card BIN)</label>
                    <input
                      type="number"
                      min={0}
                      max={8}
                      value={keepFirst}
                      onChange={(e) => setKeepFirst(Number(e.target.value))}
                      className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Preserve Suffix (e.g. 4 for Last-4)</label>
                    <input
                      type="number"
                      min={0}
                      max={8}
                      value={keepLast}
                      onChange={(e) => setKeepLast(Number(e.target.value))}
                      className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                    />
                  </div>
                </>
              )}

              {modeKey === 'tokenization' && (
                <>
                  <div className="flex items-center gap-2 pt-5">
                    <input
                      id="conv"
                      type="checkbox"
                      checked={convergent}
                      onChange={(e) => setConvergent(e.target.checked)}
                      className="rounded border-slate-700"
                    />
                    <label htmlFor="conv" className="text-xs text-slate-300">
                      Convergent (same input → same token)
                    </label>
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Token TTL (seconds, 0 = never)</label>
                    <input
                      type="number"
                      min={0}
                      value={ttlSeconds}
                      onChange={(e) => setTtlSeconds(Number(e.target.value))}
                      className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
                    />
                  </div>
                </>
              )}

              <div className="md:col-span-4 flex justify-end gap-2">
                <button type="button" onClick={() => setShowCreate(false)} className="px-3.5 py-2 rounded-lg bg-slate-800 text-xs text-slate-300">
                  Cancel
                </button>
                <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">
                  Create Transformation
                </button>
              </div>
            </form>
          )}

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
            {/* Transformations List */}
            <div className="xl:col-span-5 bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-2">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 px-1 mb-2">
                Transformations ({list.length})
              </div>
              {list.length === 0 ? (
                <div className="text-center py-12 text-slate-500 text-sm">
                  <Shuffle className="w-8 h-8 mx-auto mb-2 opacity-40" />
                  No transformations yet. Create a NIST FF1, Blind Index, Tokenization, or Masking rule.
                </div>
              ) : (
                list.map((t) => (
                  <div
                    key={t.id}
                    onClick={() => {
                      setSelected(t);
                      const tpl = templates.find((x) => x.id === t.template);
                      if (tpl) setInputVal(tpl.example);
                      setEncodedVal('');
                      setDecodedVal('');
                    }}
                    className={`cursor-pointer p-3.5 rounded-xl border flex items-center justify-between transition ${
                      selected?.id === t.id
                        ? 'bg-indigo-500/10 border-indigo-500/40'
                        : 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-white">{t.name}</span>
                        <span className="px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 font-mono text-[10px] uppercase">
                          {modeBadge(t)}
                        </span>
                        {(t.keep_first > 0 || t.keep_last > 0) && t.type === 'fpe' && (
                          <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-mono text-[10px]">
                            keep {t.keep_first}+{t.keep_last}
                          </span>
                        )}
                        {t.ttl_seconds > 0 && (
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 font-mono text-[10px]">
                            TTL {t.ttl_seconds}s
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-slate-400 mt-1 flex items-center gap-2">
                        <span>template: {t.template}</span>
                        {t.key_name && (
                          <span className="text-indigo-300 flex items-center gap-1 font-mono">
                            <KeyRound className="w-3 h-3" /> {t.key_name}
                          </span>
                        )}
                      </div>
                    </div>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDelete(t.id);
                      }}
                      className="p-1.5 text-slate-500 hover:text-red-400"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>

            {/* Live Encode / Decode Playground */}
            <div className="xl:col-span-7 bg-slate-900/70 border border-slate-800 rounded-xl p-5">
              {!selected ? (
                <div className="py-16 text-center text-sm text-slate-500">
                  Select or create a transformation to test live FF1 FPE, Blind Indexing, Masking, or Tokenization.
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="pb-3 border-b border-slate-800">
                    <h3 className="text-base font-semibold text-white">
                      {selected.name}{' '}
                      <span className="text-xs font-mono text-purple-300 ml-2 uppercase">{modeBadge(selected)}</span>
                    </h3>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Template: {selected.template}
                      {selected.key_name ? ` · Protected by KMS key "${selected.key_name}"` : ' · One-way redaction'}
                    </p>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    <div className={selected.type === 'fpe' || selected.type === 'blind-index' ? 'md:col-span-2' : 'md:col-span-3'}>
                      <label className="block text-xs text-slate-400 mb-1">Input Value (Sensitive PII / Card / SSN)</label>
                      <input
                        type="text"
                        value={inputVal}
                        onChange={(e) => setInputVal(e.target.value)}
                        className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
                      />
                    </div>
                    {(selected.type === 'fpe' || selected.type === 'blind-index') && (
                      <div>
                        <label className="block text-xs text-slate-400 mb-1">Per-Record Tweak (Optional)</label>
                        <input
                          type="text"
                          value={tweakVal}
                          onChange={(e) => setTweakVal(e.target.value)}
                          placeholder="e.g. tenant-123"
                          className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
                        />
                      </div>
                    )}
                  </div>

                  <div className="flex gap-2">
                    <button
                      onClick={handleEncode}
                      className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
                    >
                      {selected.type === 'blind-index' ? (
                        <Fingerprint className="w-3.5 h-3.5" />
                      ) : (
                        <Lock className="w-3.5 h-3.5" />
                      )}
                      {selected.type === 'blind-index' ? 'Compute Blind Index' : 'Encode'}
                    </button>
                    {selected.type !== 'masking' && selected.type !== 'blind-index' && (
                      <button
                        onClick={handleDecode}
                        disabled={!encodedVal}
                        className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"
                      >
                        <Unlock className="w-3.5 h-3.5" /> Decode
                      </button>
                    )}
                  </div>

                  {encodedVal && (
                    <div className="p-3.5 rounded-xl bg-slate-950 border border-purple-500/30">
                      <div className="text-[11px] text-purple-300 mb-1">Encoded Output (Safe to store in DB / logs)</div>
                      <div className="font-mono text-sm text-white break-all">{encodedVal}</div>
                    </div>
                  )}

                  {decodedVal && (
                    <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30">
                      <div className="text-[11px] text-emerald-300 mb-1">Decoded Original Value</div>
                      <div className="font-mono text-sm text-white break-all">{decodedVal}</div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {subTab === 'json' && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">JSON Field Dot-Path</label>
              <input
                value={jsonFieldPath}
                onChange={(e) => setJsonFieldPath(e.target.value)}
                placeholder="payment.card"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Apply Transformation</label>
              <select
                value={jsonTransName}
                onChange={(e) => setJsonTransName(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              >
                {list.map((t) => (
                  <option key={t.id} value={t.name}>
                    {t.name} ({modeBadge(t)})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Input JSON Payload</label>
              <textarea
                rows={8}
                value={jsonInput}
                onChange={(e) => setJsonInput(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Transformed JSON Output</label>
              <textarea
                rows={8}
                readOnly
                value={jsonOutput}
                placeholder="Click Encode JSON Field to transform in-place..."
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-emerald-300"
              />
            </div>
          </div>

          <div className="flex gap-2">
            <button
              onClick={() => handleJsonTransform(false)}
              disabled={!jsonTransName}
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Lock className="w-3.5 h-3.5" /> Encode JSON Field
            </button>
            <button
              onClick={() => handleJsonTransform(true)}
              disabled={!jsonOutput || !jsonTransName}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Unlock className="w-3.5 h-3.5" /> Decode JSON Field
            </button>
          </div>
        </div>
      )}

      {subTab === 'llm' && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Backing KMS Key (Encrypts Redacted PII)</label>
              <select
                value={llmKeyId}
                onChange={(e) => setLlmKeyId(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              >
                {keys.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.name} ({k.algorithm})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Redaction Token TTL (seconds)</label>
              <input
                type="number"
                min={0}
                value={llmTtl}
                onChange={(e) => setLlmTtl(Number(e.target.value))}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Raw Prompt / Free Text (Auto-detects Credit Cards, SSNs, Emails, Phones)</label>
            <textarea
              rows={3}
              value={llmInput}
              onChange={(e) => setLlmInput(e.target.value)}
              className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
            />
          </div>

          <div className="flex gap-2">
            <button
              onClick={handleRedact}
              disabled={!llmKeyId}
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Sparkles className="w-3.5 h-3.5" /> Redact PII for LLM
            </button>
            <button
              onClick={handleRehydrate}
              disabled={!llmRedacted}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Unlock className="w-3.5 h-3.5" /> Re-hydrate Original PII
            </button>
          </div>

          {llmRedacted && (
            <div className="p-4 rounded-xl bg-slate-950 border border-purple-500/30 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-purple-300">
                  LLM-Safe Redacted Text ({llmEntities.length} PII entities vaulted)
                </span>
                <div className="flex gap-1.5">
                  {llmEntities.map((e, i) => (
                    <span key={i} className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 font-mono text-[10px]">
                      {e.type}
                    </span>
                  ))}
                </div>
              </div>
              <div className="font-mono text-sm text-white break-words">{llmRedacted}</div>
            </div>
          )}

          {llmRehydrated && (
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 space-y-1">
              <div className="text-xs font-semibold text-emerald-300">Re-hydrated Response (Restored via KMS)</div>
              <div className="font-mono text-sm text-white break-words">{llmRehydrated}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
