export type SecretEditorMode = 'text' | 'pairs' | 'json';

export interface SecretPair {
  id: string;
  key: string;
  value: string;
}

export function newPair(key = '', value = ''): SecretPair {
  return { id: `${Date.now()}-${Math.random().toString(16).slice(2)}`, key, value };
}

export function tryParseJson(raw: string): unknown | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    return undefined;
  }
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isScalar(value: unknown): boolean {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value);
}

export function detectSecretMode(value: string, isMultiValue?: boolean): SecretEditorMode {
  const parsed = tryParseJson(value);
  if (parsed === undefined) return 'text';
  if (isPlainObject(parsed) && Object.values(parsed).every(isScalar)) return 'pairs';
  if (isMultiValue || Array.isArray(parsed) || isPlainObject(parsed)) return 'json';
  return 'text';
}

export function objectToPairs(obj: Record<string, unknown>): SecretPair[] {
  const entries = Object.entries(obj);
  if (entries.length === 0) return [newPair()];
  return entries.map(([key, value]) => newPair(key, value === null ? '' : String(value)));
}

export function pairsToObject(pairs: SecretPair[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const pair of pairs) {
    const key = pair.key.trim();
    if (!key) continue;
    if (Object.prototype.hasOwnProperty.call(out, key)) {
      throw new Error(`Duplicate key "${key}"`);
    }
    out[key] = pair.value;
  }
  if (Object.keys(out).length === 0) {
    throw new Error('Add at least one key/value pair');
  }
  return out;
}

export function pairsAreBlank(pairs: SecretPair[]): boolean {
  return pairs.every((pair) => !pair.key.trim() && pair.value === '');
}

export function textToPairs(text: string): SecretPair[] {
  const parsed = tryParseJson(text);
  if (isPlainObject(parsed) && Object.values(parsed).every(isScalar)) {
    return objectToPairs(parsed);
  }
  return [newPair()];
}

export function pairsToText(pairs: SecretPair[], fallbackText: string): string {
  if (pairsAreBlank(pairs)) return fallbackText;
  return JSON.stringify(pairsToObject(pairs), null, 2);
}

export function pairsToJson(pairs: SecretPair[], fallbackJson: string): string {
  if (pairsAreBlank(pairs)) return fallbackJson.trim() ? fallbackJson : '{\n}';
  return JSON.stringify(pairsToObject(pairs), null, 2);
}

export function formatSecretDisplay(value: string): string {
  const parsed = tryParseJson(value);
  if (parsed === undefined) return value;
  try {
    return JSON.stringify(parsed, null, 2);
  } catch {
    return value;
  }
}

export function prettyJson(value: string): string {
  const parsed = tryParseJson(value);
  if (parsed === undefined) return value;
  return JSON.stringify(parsed, null, 2);
}

export function secretKindLabel(secret: { is_multi_value?: boolean; value?: string }): string {
  if (secret.value) {
    const mode = detectSecretMode(secret.value, secret.is_multi_value);
    if (mode === 'pairs') return 'Pairs';
    if (mode === 'json') return 'JSON';
  }
  return secret.is_multi_value ? 'JSON' : 'Text';
}
