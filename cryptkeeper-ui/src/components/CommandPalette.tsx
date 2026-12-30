import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Search,
  KeyRound,
  FolderKey,
  Award,
  HardDrive,
  RotateCw,
  ShieldCheck,
  ArrowRight,
  Terminal,
  X,
} from 'lucide-react';
import { api } from '../api';
import { ManagedKey, SecretPath } from '../types';

interface Props {
  open: boolean;
  onClose: () => void;
  onNavigate: (tab: string) => void;
  features?: Record<string, boolean>;
}

interface PaletteItem {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: React.FC<{ className?: string }>;
  action: () => Promise<void> | void;
}

export const CommandPalette: React.FC<Props> = ({ open, onClose, onNavigate, features }) => {
  const [query, setQuery] = useState('');
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [paths, setPaths] = useState<SecretPath[]>([]);
  const [activeIdx, setActiveIdx] = useState(0);
  const [feedback, setFeedback] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setActiveIdx(0);
    setFeedback('');
    setTimeout(() => inputRef.current?.focus(), 20);
    Promise.all([
      api.get<ManagedKey[]>('/kms/keys').catch(() => []),
      api.get<SecretPath[]>('/paths').catch(() => []),
    ]).then(([k, p]) => {
      setKeys(Array.isArray(k) ? k : []);
      setPaths(Array.isArray(p) ? p : []);
    });
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const navItems: PaletteItem[] = [
      { id: 'nav-overview', group: 'Navigate', label: 'Platform Overview', hint: 'Cluster topology & Watchtower', icon: ArrowRight, action: () => { onNavigate('overview'); onClose(); } },
      { id: 'nav-kms', group: 'Navigate', label: 'KMS & PQC Keys', hint: 'ML-KEM, ML-DSA, AES, Cloud CMK', icon: KeyRound, action: () => { onNavigate('kms'); onClose(); } },
      ...(features?.kmip === false ? [] : [{ id: 'nav-kmip', group: 'Navigate', label: 'KMIP Server', hint: 'OASIS TTLV :5696', icon: Terminal, action: () => { onNavigate('kmip'); onClose(); } }]),
      ...(features?.transform === false ? [] : [{ id: 'nav-transform', group: 'Navigate', label: 'Transform Engine', hint: 'FF1, Blind Index, LLM Guard', icon: ArrowRight, action: () => { onNavigate('transform'); onClose(); } }]),
      { id: 'nav-backends', group: 'Navigate', label: 'Storage Backends', hint: 'HSM, Cloud KMS & Tenants', icon: ArrowRight, action: () => { onNavigate('backends'); onClose(); } },
      { id: 'nav-secrets', group: 'Navigate', label: 'Secrets Vault', hint: 'Versioned KV namespaces', icon: FolderKey, action: () => { onNavigate('secrets'); onClose(); } },
      ...(features?.pki === false ? [] : [{ id: 'nav-pki', group: 'Navigate', label: 'PKI & Sub-CAs', hint: 'PQC Hybrid certs & ACME v2', icon: Award, action: () => { onNavigate('pki'); onClose(); } }]),
      { id: 'nav-access', group: 'Navigate', label: 'Access & RBAC', hint: 'Scoped RBAC, Tokens, Quorum, Shamir', icon: ShieldCheck, action: () => { onNavigate('access'); onClose(); } },
      { id: 'nav-wal', group: 'Navigate', label: 'WAL & Audit Chain', hint: 'Encrypted hash chain & anchoring', icon: HardDrive, action: () => { onNavigate('wal'); onClose(); } },
      { id: 'nav-integrations', group: 'Navigate', label: 'Integrations', hint: 'CMDB/CBOM, Webhooks & SIEM', icon: ArrowRight, action: () => { onNavigate('integrations'); onClose(); } },
      { id: 'nav-admin', group: 'Navigate', label: 'Admin Settings', hint: 'Feature toggles, OIDC/SSO & Crypto Policies', icon: ShieldCheck, action: () => { onNavigate('admin'); onClose(); } },
    ];

    const quickActions: PaletteItem[] = [
      {
        id: 'act-wal-verify',
        group: 'Quick Actions',
        label: 'Verify Encrypted WAL Integrity',
        hint: 'POST /api/wal/verify',
        icon: ShieldCheck,
        action: async () => {
          try {
            const res = await api.post<{ valid: boolean; records_checked: number }>('/wal/verify');
            setFeedback(res.valid ? `✓ WAL Verified (${res.records_checked} records intact)` : '✗ WAL integrity check failed');
          } catch (err) {
            setFeedback(`✗ ${err instanceof Error ? err.message : 'WAL verify failed'}`);
          }
        },
      },
    ];

    const keyActions: PaletteItem[] = keys.slice(0, 12).flatMap((k) => {
      const list: PaletteItem[] = [
        {
          id: `key-open-${k.id}`,
          group: 'KMS Keys',
          label: k.name,
          hint: `${k.algorithm} · v${k.current_version} · ${k.state}`,
          icon: KeyRound,
          action: () => {
            onNavigate('kms');
            onClose();
          },
        },
      ];
      if (k.state === 'Active') {
        list.push({
          id: `key-rot-${k.id}`,
          group: 'Quick Actions',
          label: `rotate ${k.name}`,
          hint: `Rotate to v${k.current_version + 1}`,
          icon: RotateCw,
          action: async () => {
            try {
              const updated = await api.post<ManagedKey>(`/kms/keys/${k.id}/rotate`);
              setFeedback(`✓ Rotated "${updated.name}" to v${updated.current_version}`);
            } catch (err) {
              setFeedback(`✗ ${err instanceof Error ? err.message : 'Rotate failed'}`);
            }
          },
        });
      }
      return list;
    });

    const nsItems: PaletteItem[] = paths.map((p) => ({
      id: `ns-${p.id}`,
      group: 'Secrets Namespaces',
      label: p.path,
      hint: 'Open in Secrets Vault',
      icon: FolderKey,
      action: () => {
        onNavigate('secrets');
        onClose();
      },
    }));

    const all = [...quickActions, ...keyActions, ...nsItems, ...navItems];
    const q = query.trim().toLowerCase();
    if (!q) return all.slice(0, 14);
    return all.filter((it) => `${it.label} ${it.hint || ''} ${it.group}`.toLowerCase().includes(q)).slice(0, 14);
  }, [keys, paths, query, onNavigate, onClose]);

  if (!open) return null;

  const handleKeyDown = async (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIdx((i) => Math.min(i + 1, Math.max(0, items.length - 1)));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIdx((i) => Math.max(i - 1, 0));
    } else if (e.key === 'Enter' && items[activeIdx]) {
      e.preventDefault();
      await items[activeIdx].action();
    }
  };

  return createPortal(
    <div
      onClick={onClose}
      className="fixed inset-0 z-50 ck-backdrop backdrop-blur-sm flex items-start justify-center pt-24 px-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
        className="w-full max-w-xl bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl overflow-hidden"
      >
        <div className="px-4 py-3.5 border-b border-slate-800 flex items-center gap-3">
          <Search className="w-4 h-4 text-indigo-400 shrink-0" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIdx(0);
            }}
            placeholder='Type a command (e.g. "rotate ...", "verify wal") or jump to any key, namespace, or page...'
            className="flex-1 bg-transparent text-sm text-white placeholder-slate-500 focus:outline-none"
          />
          <button onClick={onClose} className="p-1 rounded text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>

        {feedback && (
          <div className="px-4 py-2 bg-emerald-500/15 border-b border-emerald-500/30 text-xs font-mono text-emerald-300">
            {feedback}
          </div>
        )}

        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {items.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-500">No matching commands or objects.</div>
          ) : (
            items.map((it, idx) => {
              const Icon = it.icon;
              return (
                <button
                  key={it.id}
                  onClick={() => it.action()}
                  onMouseEnter={() => setActiveIdx(idx)}
                  className={`w-full px-3 py-2.5 rounded-xl flex items-center justify-between text-left transition ${
                    idx === activeIdx
                      ? 'bg-indigo-600/20 text-white border border-indigo-500/40'
                      : 'text-slate-300 hover:bg-slate-800/60 border border-transparent'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon className="w-4 h-4 text-indigo-400 shrink-0" />
                    <span className="text-sm font-medium truncate">{it.label}</span>
                    <span className="text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 shrink-0">
                      {it.group}
                    </span>
                  </div>
                  {it.hint && <span className="text-xs font-mono text-slate-500 shrink-0 ml-2">{it.hint}</span>}
                </button>
              );
            })
          )}
        </div>

        <div className="px-4 py-2 border-t border-slate-800 bg-slate-950/60 flex items-center justify-between text-[11px] text-slate-500">
          <span>↑↓ Navigate · ↵ Run · Esc Close</span>
          <span className="font-mono">⌘K Command Palette</span>
        </div>
      </div>
    </div>,
    document.body
  );
};
