import React, { useState } from 'react';
import { Plus, Tag, X } from 'lucide-react';

interface Props {
  tags: Record<string, string>;
  onSave: (next: Record<string, string>) => Promise<void> | void;
  disabled?: boolean;
}

const SUGGESTED_KEYS = ['app', 'owner', 'env', 'cost_center', 'asset_id', 'compliance'];

export const TagEditor: React.FC<Props> = ({ tags, onSave, disabled }) => {
  const [keyInput, setKeyInput] = useState('');
  const [valInput, setValInput] = useState('');
  const [saving, setSaving] = useState(false);

  const entries = Object.entries(tags || {});

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    const k = keyInput.trim();
    const v = valInput.trim();
    if (!k || !v) return;
    setSaving(true);
    try {
      await onSave({ ...(tags || {}), [k]: v });
      setKeyInput('');
      setValInput('');
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async (k: string) => {
    const next = { ...(tags || {}) };
    delete next[k];
    setSaving(true);
    try {
      await onSave(next);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
          <Tag className="w-3.5 h-3.5 text-indigo-400" /> Enterprise Metadata &amp; Labels
        </span>
        <span className="text-[11px] text-slate-500">Included in CMDB, CBOM &amp; Webhooks</span>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {entries.length === 0 ? (
          <span className="text-xs text-slate-500">
            No metadata tags attached yet (e.g. app, owner, env, cost_center, asset_id).
          </span>
        ) : (
          entries.map(([k, v]) => (
            <span
              key={k}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-indigo-500/10 border border-indigo-500/25 text-xs"
            >
              <span className="text-slate-400">{k}=</span>
              <span className="text-white font-medium">{v}</span>
              {!disabled && (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => handleRemove(k)}
                  className="text-slate-400 hover:text-red-400 transition"
                  title={`Remove ${k}`}
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </span>
          ))
        )}
      </div>

      {!disabled && (
        <form onSubmit={handleAdd} className="flex flex-wrap items-center gap-2 pt-1">
          <input
            list="ck-tag-key-suggestions"
            value={keyInput}
            onChange={(e) => setKeyInput(e.target.value)}
            placeholder="Key (e.g. app, owner, asset_id)"
            className="flex-1 min-w-[140px] px-2.5 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-white focus:outline-none focus:border-indigo-500"
          />
          <datalist id="ck-tag-key-suggestions">
            {SUGGESTED_KEYS.map((sk) => (
              <option key={sk} value={sk} />
            ))}
          </datalist>
          <input
            value={valInput}
            onChange={(e) => setValInput(e.target.value)}
            placeholder="Value (e.g. payments-api)"
            className="flex-1 min-w-[140px] px-2.5 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-white focus:outline-none focus:border-indigo-500"
          />
          <button
            type="submit"
            disabled={saving || !keyInput.trim() || !valInput.trim()}
            className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1 disabled:opacity-40"
          >
            <Plus className="w-3.5 h-3.5" /> Add
          </button>
        </form>
      )}
    </div>
  );
};
