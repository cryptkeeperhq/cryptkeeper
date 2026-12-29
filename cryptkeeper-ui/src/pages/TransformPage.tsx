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
} from 'lucide-react';
import { api } from '../api';
import { ManagedKey } from '../types';

interface TemplateSpec {
  id: string;
  name: string;
  alphabet: string;
  example: string;
  description: string;
}

interface Transformation {
  id: string;
  name: string;
  type: 'fpe' | 'masking' | 'tokenization';
  key_id?: string;
  key_name?: string;
  template: string;
  masking_char?: string;
  keep_last: number;
  created_at: string;
}

export const TransformPage: React.FC = () => {
  const [list, setList] = useState<Transformation[]>([]);
  const [templates, setTemplates] = useState<TemplateSpec[]>([]);
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [selected, setSelected] = useState<Transformation | null>(null);
  const [showCreate, setShowCreate] = useState(false);

  // Create form
  const [name, setName] = useState('');
  const [type, setType] = useState<'fpe' | 'masking' | 'tokenization'>('fpe');
  const [keyId, setKeyId] = useState('');
  const [template, setTemplate] = useState('credit-card');
  const [keepLast, setKeepLast] = useState(4);

  // Playground
  const [inputVal, setInputVal] = useState('4532-0151-1283-0366');
  const [encodedVal, setEncodedVal] = useState('');
  const [decodedVal, setDecodedVal] = useState('');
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
    if (!selected && trList.length > 0) setSelected(trList[0]);
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const created = await api.post<Transformation>('/transform/transformations', {
        name,
        type,
        key_id: type === 'masking' ? '' : keyId,
        template,
        keep_last: keepLast,
      });
      setName('');
      setShowCreate(false);
      setNotice(`Created ${created.type.toUpperCase()} transformation "${created.name}"`);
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
      });
      setDecodedVal(res.decoded_value);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decode failed');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Transform Engine</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Opt-in Format-Preserving Encryption (FF3-1), Masking &amp; Tokenization layered on top of your KMS keys
          </p>
        </div>
        <button
          onClick={() => setShowCreate((v) => !v)}
          className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
        >
          <Plus className="w-4 h-4" /> New Transformation
        </button>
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
              placeholder="ccn-fpe"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Mode</label>
            <select
              value={type}
              onChange={(e) => setType(e.target.value as typeof type)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
            >
              <option value="fpe">FPE (FF3-1 Format-Preserving)</option>
              <option value="masking">Masking (One-Way Redaction)</option>
              <option value="tokenization">Tokenization (Reversible Vault)</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Template</label>
            <select
              value={template}
              onChange={(e) => setTemplate(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
            >
              {templates.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>

          {type !== 'masking' ? (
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
            <div>
              <label className="block text-xs text-slate-400 mb-1">Keep Last N Chars</label>
              <input
                type="number"
                min={0}
                max={8}
                value={keepLast}
                onChange={(e) => setKeepLast(Number(e.target.value))}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white"
              />
            </div>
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
              No transformations yet. Create an FPE, Masking, or Tokenization rule on top of a KMS key.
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
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-white">{t.name}</span>
                    <span className="px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 font-mono text-[10px] uppercase">
                      {t.type}
                    </span>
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
              Select or create a transformation to test live FPE, Masking, or Tokenization.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="pb-3 border-b border-slate-800">
                <h3 className="text-base font-semibold text-white">
                  {selected.name} <span className="text-xs font-mono text-purple-300 ml-2 uppercase">{selected.type}</span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Template: {selected.template}
                  {selected.key_name ? ` · Protected by KMS key "${selected.key_name}"` : ' · One-way redaction'}
                </p>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Input Value (Sensitive PII / Card / SSN)</label>
                <input
                  type="text"
                  value={inputVal}
                  onChange={(e) => setInputVal(e.target.value)}
                  className="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
                />
              </div>

              <div className="flex gap-2">
                <button
                  onClick={handleEncode}
                  className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
                >
                  <Lock className="w-3.5 h-3.5" /> Encode
                </button>
                {selected.type !== 'masking' && (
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
                  <div className="font-mono text-sm text-white">{encodedVal}</div>
                </div>
              )}

              {decodedVal && (
                <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30">
                  <div className="text-[11px] text-emerald-300 mb-1">Decoded Original Value</div>
                  <div className="font-mono text-sm text-white">{decodedVal}</div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
