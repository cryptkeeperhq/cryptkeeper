import React, { useMemo, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import {
  SecretEditorMode,
  SecretPair,
  detectSecretMode,
  newPair,
  objectToPairs,
  pairsToJson,
  pairsToObject,
  pairsToText,
  prettyJson,
  textToPairs,
  tryParseJson,
  isPlainObject,
  isScalar,
} from '../secretValue';

export interface SecretEditorSave {
  key: string;
  value: string;
  isMultiValue: boolean;
  multiValue?: Record<string, unknown>;
}

interface Props {
  mode: 'create' | 'edit';
  initialKey?: string;
  initialValue?: string;
  initialMultiValue?: boolean;
  saving?: boolean;
  onCancel: () => void;
  onSave: (payload: SecretEditorSave) => Promise<void> | void;
}

const MODES: { id: SecretEditorMode; label: string; hint: string }[] = [
  { id: 'text', label: 'Text', hint: 'Single string value' },
  { id: 'pairs', label: 'Key / Value', hint: 'Multiple named fields' },
  { id: 'json', label: 'JSON', hint: 'Object, array, or nested JSON' },
];

export const SecretEditor: React.FC<Props> = ({
  mode,
  initialKey = '',
  initialValue = '',
  initialMultiValue,
  saving,
  onCancel,
  onSave,
}) => {
  const startingMode = detectSecretMode(initialValue, initialMultiValue);
  const parsedInitial = tryParseJson(initialValue);

  const [secretKey, setSecretKey] = useState(initialKey);
  const [editorMode, setEditorMode] = useState<SecretEditorMode>(startingMode);
  const [textValue, setTextValue] = useState(initialValue);
  const [jsonValue, setJsonValue] = useState(
    startingMode === 'json' || startingMode === 'pairs' ? prettyJson(initialValue) : initialValue
  );
  const [pairs, setPairs] = useState<SecretPair[]>(
    isPlainObject(parsedInitial) ? objectToPairs(parsedInitial) : [newPair()]
  );
  const [error, setError] = useState('');

  const jsonError = useMemo(() => {
    if (editorMode !== 'json' || !jsonValue.trim()) return '';
    return tryParseJson(jsonValue) === undefined ? 'JSON is invalid' : '';
  }, [editorMode, jsonValue]);

  const switchMode = (next: SecretEditorMode) => {
    setError('');
    if (next === editorMode) return;

    if (editorMode === 'text') {
      if (next === 'json') setJsonValue(prettyJson(textValue) || textValue);
      if (next === 'pairs') setPairs(textToPairs(textValue));
    } else if (editorMode === 'json') {
      if (next === 'text') setTextValue(jsonValue);
      if (next === 'pairs') {
        const parsed = tryParseJson(jsonValue);
        if (jsonValue.trim() && (!isPlainObject(parsed) || !Object.values(parsed).every(isScalar))) {
          setError('Key/value mode only supports a flat JSON object. Stay in JSON for nested data.');
          return;
        }
        setPairs(isPlainObject(parsed) ? objectToPairs(parsed) : [newPair()]);
      }
    } else {
      try {
        if (next === 'json') setJsonValue(pairsToJson(pairs, jsonValue));
        if (next === 'text') setTextValue(pairsToText(pairs, textValue));
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to convert key/value pairs');
        return;
      }
    }
    setEditorMode(next);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    const key = secretKey.trim();
    if (!key) {
      setError('Secret key is required');
      return;
    }

    try {
      if (editorMode === 'text') {
        if (!textValue) {
          setError('Secret value is required');
          return;
        }
        await onSave({ key, value: textValue, isMultiValue: false });
        return;
      }

      if (editorMode === 'pairs') {
        const multiValue = pairsToObject(pairs);
        await onSave({
          key,
          value: JSON.stringify(multiValue),
          isMultiValue: true,
          multiValue,
        });
        return;
      }

      const parsed = tryParseJson(jsonValue);
      if (parsed === undefined) {
        setError('Enter valid JSON before saving');
        return;
      }
      await onSave({
        key,
        value: JSON.stringify(parsed),
        isMultiValue: true,
        multiValue: isPlainObject(parsed) ? parsed : undefined,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save secret');
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <div>
        <label className="block text-xs text-slate-400 mb-1">Secret Key</label>
        <input
          type="text"
          required
          disabled={mode === 'edit'}
          value={secretKey}
          onChange={(e) => setSecretKey(e.target.value)}
          placeholder="DB_CREDENTIALS"
          className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white disabled:opacity-60"
        />
      </div>

      <div>
        <div className="flex items-center justify-between gap-2 mb-2">
          <label className="block text-xs text-slate-400">Value</label>
          <div className="flex bg-slate-950 p-1 rounded-lg border border-slate-800 text-[11px]">
            {MODES.map((item) => (
              <button
                key={item.id}
                type="button"
                title={item.hint}
                onClick={() => switchMode(item.id)}
                className={`px-2.5 py-1 rounded-md transition ${
                  editorMode === item.id ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        {editorMode === 'text' && (
          <textarea
            required
            rows={6}
            value={textValue}
            onChange={(e) => setTextValue(e.target.value)}
            placeholder="Secret value"
            className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
          />
        )}

        {editorMode === 'pairs' && (
          <div className="space-y-2">
            {pairs.map((pair, idx) => (
              <div key={pair.id} className="grid grid-cols-[1fr_1fr_auto] gap-2">
                <input
                  type="text"
                  value={pair.key}
                  onChange={(e) =>
                    setPairs((prev) => prev.map((p) => (p.id === pair.id ? { ...p, key: e.target.value } : p)))
                  }
                  placeholder={idx === 0 ? 'username' : 'key'}
                  className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
                />
                <input
                  type="text"
                  value={pair.value}
                  onChange={(e) =>
                    setPairs((prev) => prev.map((p) => (p.id === pair.id ? { ...p, value: e.target.value } : p)))
                  }
                  placeholder="value"
                  className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
                />
                <button
                  type="button"
                  onClick={() => setPairs((prev) => (prev.length === 1 ? [newPair()] : prev.filter((p) => p.id !== pair.id)))}
                  className="p-2 rounded-lg text-slate-400 hover:text-red-400 hover:bg-slate-800"
                  title="Remove field"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
            <button
              type="button"
              onClick={() => setPairs((prev) => [...prev, newPair()])}
              className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 flex items-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" /> Add field
            </button>
          </div>
        )}

        {editorMode === 'json' && (
          <div className="space-y-2">
            <textarea
              required
              rows={12}
              value={jsonValue}
              onChange={(e) => setJsonValue(e.target.value)}
              placeholder={'{\n  "username": "app",\n  "password": "••••"\n}'}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white"
            />
            <div className="flex items-center justify-between">
              <span className={`text-[11px] ${jsonError ? 'text-amber-300' : 'text-slate-500'}`}>
                {jsonError || 'Objects, arrays, and nested JSON are stored as one encrypted secret.'}
              </span>
              <button
                type="button"
                onClick={() => {
                  const parsed = tryParseJson(jsonValue);
                  if (parsed === undefined) {
                    setError('JSON is invalid');
                    return;
                  }
                  setError('');
                  setJsonValue(JSON.stringify(parsed, null, 2));
                }}
                className="text-[11px] text-indigo-300 hover:text-indigo-200"
              >
                Format JSON
              </button>
            </div>
          </div>
        )}
      </div>

      {error && <p className="text-xs text-amber-300">{error}</p>}

      <div className="flex justify-end gap-2 pt-1">
        <button
          type="button"
          onClick={onCancel}
          className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200"
        >
          Cancel
        </button>
        <button
          type="submit"
          disabled={saving}
          className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white disabled:opacity-50"
        >
          {saving ? 'Saving…' : mode === 'edit' ? 'Save New Version' : 'Save Secret'}
        </button>
      </div>
    </form>
  );
};
