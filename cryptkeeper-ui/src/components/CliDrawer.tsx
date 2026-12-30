import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Terminal, ChevronUp, ChevronDown, Play, Trash2, Copy, CheckCircle2 } from 'lucide-react';
import { api } from '../api';
import { copyToClipboard } from '../utils/clipboard';
import { ManagedKey, SecretPath } from '../types';

interface HistoryItem {
  id: number;
  command: string;
  output: string;
  isError?: boolean;
}

const PAGE_SUGGESTIONS: Record<string, { label: string; cmd: string }[]> = {
  overview: [
    { label: 'Cluster HA', cmd: 'cluster status' },
    { label: 'List Keys', cmd: 'kms list' },
    { label: 'KMIP Status', cmd: 'kmip status' },
    { label: 'Verify WAL', cmd: 'wal verify' },
  ],
  kms: [
    { label: 'List Keys', cmd: 'kms list' },
    { label: 'Create ML-KEM-768', cmd: 'kms create demo-mlkem ML-KEM-768' },
    { label: 'Create ML-DSA-65', cmd: 'kms create demo-mldsa ML-DSA-65' },
    { label: 'Create Hybrid (RAM)', cmd: 'kms create demo-hybrid X25519-ML-KEM-768 memory' },
  ],
  transform: [
    { label: 'List Keys', cmd: 'kms list' },
    { label: 'Verify WAL', cmd: 'wal verify' },
  ],
  backends: [
    { label: 'List Backends', cmd: 'kms backends' },
    { label: 'Create RAM Key', cmd: 'kms create ram-pqc ML-KEM-768 memory' },
  ],
  pki: [
    { label: 'List Sub-CAs', cmd: 'pki intermediates' },
    { label: 'List Issued Certs', cmd: 'pki certs' },
  ],
  kmip: [
    { label: 'KMIP Status', cmd: 'kmip status' },
    { label: 'KMIP-Accessible Keys', cmd: 'kms list' },
  ],
  secrets: [
    { label: 'List Namespaces', cmd: 'secrets paths' },
    { label: 'List Secrets', cmd: 'secrets list /projects/foo' },
    { label: 'Put Secret', cmd: 'secrets put /projects/foo demo_key hello123' },
    { label: 'Put JSON Secret', cmd: 'secrets put /projects/foo db {"username":"app","password":"s3cr3t"}' },
    { label: 'Get Secret', cmd: 'secrets get /projects/foo bar' },
    { label: 'Delete Secret', cmd: 'secrets delete /projects/foo demo_key' },
  ],
  access: [
    { label: 'Built-in Roles', cmd: 'access roles' },
    { label: 'Role Bindings', cmd: 'access bindings' },
    { label: 'API Tokens', cmd: 'access tokens' },
  ],
  wal: [
    { label: 'WAL Status', cmd: 'wal status' },
    { label: 'Verify WAL Integrity', cmd: 'wal verify' },
  ],
};

const HELP_TEXT = `Commands (mirror ./cryptkeeper-cli):
  kms list | kms create <name> <alg> [backend] | kms rotate <id> | kms encrypt <id> <text> | kms decrypt <id> <ct> | kms sign <id> <msg> | kms backends
  secrets paths | secrets mkns <path> | secrets list <path> | secrets put <path> <key> <value> | secrets get <path> <key> | secrets delete <path> <key>
  pki intermediates | pki certs | pki crl <subca-id>
  kmip status | access roles | access bindings | access tokens | wal status | wal verify | clear`;

interface Props {
  tab: string;
}

export const CliDrawer: React.FC<Props> = ({ tab }) => {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);
  const [running, setRunning] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState('');
  const [liveNs, setLiveNs] = useState('/projects/app');
  const [liveKey, setLiveKey] = useState('');
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    Promise.all([
      api.get<SecretPath[]>('/paths').catch(() => []),
      api.get<ManagedKey[]>('/kms/keys').catch(() => []),
    ]).then(([p, k]) => {
      if (Array.isArray(p) && p.length > 0) setLiveNs(p[0].path);
      if (Array.isArray(k) && k.length > 0) setLiveKey(k[0].name);
    });
  }, [tab]);

  const suggestions = useMemo(() => {
    const base = PAGE_SUGGESTIONS[tab] || PAGE_SUGGESTIONS.overview;
    return base.map((s) => ({
      ...s,
      cmd: s.cmd.replace(/\/projects\/foo/g, liveNs),
    })).concat(
      tab === 'kms' && liveKey ? [{ label: `Rotate ${liveKey}`, cmd: `kms rotate ${liveKey}` }] : []
    );
  }, [tab, liveNs, liveKey]);

  const append = (command: string, output: string, isError: boolean) => {
    setHistory((prev) => [...prev, { id: Date.now() + Math.random(), command, output, isError }]);
    setTimeout(() => endRef.current?.scrollIntoView({ behavior: 'smooth' }), 40);
  };

  const runCommand = async (rawCmd: string) => {
    const trimmed = rawCmd.trim();
    if (!trimmed) return;
    if (!open) setOpen(true);

    setCmdHistory((prev) => [trimmed, ...prev]);
    setHistIdx(-1);

    const parts = trimmed.match(/(?:[^\s"]+|"[^"]*")+/g)?.map((s) => s.replace(/^"|"$/g, '')) || [];
    const [ns, action, ...rest] = parts;

    if (ns === 'clear') {
      setHistory([]);
      return;
    }
    if (ns === 'help') {
      append(trimmed, HELP_TEXT, false);
      return;
    }

    setRunning(true);
    try {
      let result: unknown;
      if (ns === 'kms') {
        if (action === 'list') result = await api.get('/kms/keys');
        else if (action === 'backends') result = await api.get('/kms/backends');
        else if (action === 'create') {
          const [name, alg = 'ML-KEM-768', backend = 'postgres'] = rest;
          if (!name) throw new Error('Usage: kms create <name> <alg> [backend]');
          result = await api.post('/kms/keys', { name, algorithm: alg, backend_id: backend });
        } else if (action === 'rotate') {
          if (!rest[0]) throw new Error('Usage: kms rotate <key-id-or-name>');
          result = await api.post(`/kms/keys/${rest[0]}/rotate`);
        } else if (action === 'encrypt') {
          if (rest.length < 2) throw new Error('Usage: kms encrypt <key-id-or-name> <plaintext>');
          result = await api.post(`/kms/keys/${rest[0]}/encrypt`, { plaintext: rest.slice(1).join(' ') });
        } else if (action === 'decrypt') {
          if (rest.length < 2) throw new Error('Usage: kms decrypt <key-id-or-name> <ciphertext>');
          result = await api.post(`/kms/keys/${rest[0]}/decrypt`, { ciphertext: rest[1] });
        } else if (action === 'sign') {
          if (rest.length < 2) throw new Error('Usage: kms sign <key-id-or-name> <message>');
          result = await api.post(`/kms/keys/${rest[0]}/sign`, { message: rest.slice(1).join(' ') });
        } else {
          throw new Error(`Unknown kms subcommand: ${action || '(none)'}`);
        }
      } else if (ns === 'pki') {
        if (action === 'intermediates') result = await api.get('/pki/v2/intermediates');
        else if (action === 'certs') result = await api.get('/pki/v2/certificates');
        else if (action === 'crl') {
          if (!rest[0]) throw new Error('Usage: pki crl <subca-id>');
          result = await api.get(`/pki/v2/intermediates/${rest[0]}/crl`);
        } else {
          throw new Error(`Unknown pki subcommand: ${action || '(none)'}`);
        }
      } else if (ns === 'cluster' && action === 'status') {
        result = await api.get('/cluster/status');
      } else if (ns === 'kmip' && action === 'status') {
        result = await api.get('/kmip/status');
      } else if (ns === 'secrets') {
        if (action === 'paths') {
          result = await api.get('/paths');
        } else if (action === 'mkns') {
          if (!rest[0]) throw new Error('Usage: secrets mkns <namespace-path>');
          result = await api.post('/paths', { path: rest[0], engine_type: 'kv' });
        } else if (action === 'list') {
          if (!rest[0]) throw new Error('Usage: secrets list <namespace-path>');
          result = await api.get(`/secrets?path=${encodeURIComponent(rest[0])}`);
        } else if (action === 'put' || action === 'create') {
          if (rest.length < 3) throw new Error('Usage: secrets put <namespace-path> <key> <value>');
          const [nsPath, key, ...valParts] = rest;
          const allPaths = await api.get<{ id: string; path: string }[]>('/paths');
          const match = allPaths.find((p) => p.path === nsPath);
          if (!match) throw new Error(`Namespace "${nsPath}" not found. Create it with: secrets mkns ${nsPath}`);
          result = await api.post(`/secrets?path=${encodeURIComponent(nsPath)}`, {
            path_id: match.id,
            key,
            value: valParts.join(' '),
          });
        } else if (action === 'get') {
          if (rest.length < 2) throw new Error('Usage: secrets get <namespace-path> <key> [version]');
          const [nsPath, key, ver] = rest;
          const vq = ver ? `&version=${encodeURIComponent(ver)}` : '';
          result = await api.get(`/secrets/version?path=${encodeURIComponent(nsPath)}&key=${encodeURIComponent(key)}${vq}`);
        } else if (action === 'delete' || action === 'del') {
          if (rest.length < 2) throw new Error('Usage: secrets delete <namespace-path> <key> [version]');
          const [nsPath, key, verArg] = rest;
          let ver = verArg;
          if (!ver) {
            const cur = await api.get<{ version?: number }>(`/secrets/version?path=${encodeURIComponent(nsPath)}&key=${encodeURIComponent(key)}`).catch(() => ({ version: 1 }));
            ver = String(cur.version || 1);
          }
          result = await api.del(`/secrets/delete?path=${encodeURIComponent(nsPath)}&key=${encodeURIComponent(key)}&version=${encodeURIComponent(ver)}`);
        } else {
          throw new Error('Usage: secrets <paths|mkns|list|put|get|delete>');
        }
      } else if (ns === 'wal') {
        if (action === 'status') result = await api.get('/wal/status');
        else if (action === 'verify') result = await api.post('/wal/verify');
        else throw new Error('Usage: wal <status|verify>');
      } else if (ns === 'access') {
        if (action === 'roles') result = await api.get('/access/roles');
        else if (action === 'tokens') result = await api.get('/access/tokens');
        else if (action === 'bindings') result = await api.get('/access/bindings');
        else throw new Error('Usage: access <roles|tokens|bindings>');
      } else {
        throw new Error(`Unknown command "${trimmed}". Type "help" for commands.`);
      }

      const formatted = typeof result === 'string' ? result : JSON.stringify(result, null, 2);
      append(trimmed, formatted, false);
    } catch (err) {
      append(trimmed, err instanceof Error ? err.message : String(err), true);
    } finally {
      setRunning(false);
    }
  };

  const handleCopy = (cmd: string) => {
    void copyToClipboard(`./cryptkeeper-cli ${cmd}`);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(''), 1500);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const c = input;
    setInput('');
    runCommand(c);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowUp' && cmdHistory.length > 0) {
      e.preventDefault();
      const next = Math.min(histIdx + 1, cmdHistory.length - 1);
      setHistIdx(next);
      setInput(cmdHistory[next]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (histIdx <= 0) {
        setHistIdx(-1);
        setInput('');
      } else {
        const next = histIdx - 1;
        setHistIdx(next);
        setInput(cmdHistory[next]);
      }
    }
  };

  return (
    <div className="cli-drawer-dark shrink-0 bg-slate-950 border-t border-slate-800/90">
      {/* Slim Always-Visible Bar with Context-Aware CLI Chips */}
      <div className="px-4 py-2 bg-slate-900/80 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0 overflow-x-auto">
          <button
            onClick={() => setOpen((v) => !v)}
            className="flex items-center gap-2 text-xs font-semibold text-emerald-400 hover:text-emerald-300 shrink-0"
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>CLI Drawer</span>
            {open ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronUp className="w-3.5 h-3.5" />}
          </button>

          <span className="text-slate-700 text-xs shrink-0">|</span>

          <div className="flex items-center gap-1.5 overflow-x-auto">
            {suggestions.map((s) => (
              <div
                key={s.cmd}
                className="flex items-center rounded-md bg-slate-950 border border-slate-800 hover:border-indigo-500/40 shrink-0"
              >
                <button
                  onClick={() => runCommand(s.cmd)}
                  disabled={running}
                  title={`Run: cryptkeeper-cli ${s.cmd}`}
                  className="px-2 py-1 text-[11px] font-mono text-indigo-300 hover:text-white flex items-center gap-1"
                >
                  <Play className="w-2.5 h-2.5" />
                  <span>{s.cmd}</span>
                </button>
                <button
                  onClick={() => handleCopy(s.cmd)}
                  title="Copy local CLI command"
                  className="px-1.5 py-1 text-slate-500 hover:text-slate-200 border-l border-slate-800"
                >
                  {copiedCmd === s.cmd ? (
                    <CheckCircle2 className="w-2.5 h-2.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-2.5 h-2.5" />
                  )}
                </button>
              </div>
            ))}
          </div>
        </div>

        {open && (
          <button
            onClick={() => setHistory([])}
            title="Clear output"
            className="text-xs text-slate-500 hover:text-slate-200 flex items-center gap-1 shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" /> Clear
          </button>
        )}
      </div>

      {/* Expandable Terminal Body */}
      {open && (
        <div className="border-t border-slate-800/80">
          <div className="h-52 overflow-y-auto px-4 py-3 font-mono text-xs space-y-3 bg-slate-950">
            {history.length === 0 ? (
              <div className="text-slate-500">
                Click any command chip above or type a command below (try <span className="text-emerald-400">help</span>). Every command matches <span className="text-slate-300">./cryptkeeper-cli</span>.
              </div>
            ) : (
              history.map((item) => (
                <div key={item.id} className="space-y-1">
                  <div className="flex items-center gap-2 text-emerald-400">
                    <span>$</span>
                    <span className="text-white">cryptkeeper-cli {item.command}</span>
                  </div>
                  <pre
                    className={`pl-4 whitespace-pre-wrap break-all ${
                      item.isError ? 'text-red-400' : 'text-slate-300'
                    }`}
                  >
                    {item.output}
                  </pre>
                </div>
              ))
            )}
            <div ref={endRef} />
          </div>

          <form
            onSubmit={handleSubmit}
            className="px-4 py-2 bg-slate-900/60 border-t border-slate-800/80 flex items-center gap-2"
          >
            <span className="font-mono text-xs text-emerald-400">$ cryptkeeper-cli</span>
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Type a command (e.g. kms list, wal verify, help)..."
              className="flex-1 bg-transparent text-xs font-mono text-white placeholder-slate-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={running}
              className="px-3 py-1 rounded-md bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white"
            >
              Run
            </button>
          </form>
        </div>
      )}
    </div>
  );
};
