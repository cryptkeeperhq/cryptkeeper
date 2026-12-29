import React, { useEffect, useState } from 'react';
import {
  KeyRound,
  Cpu,
  HardDrive,
  Network,
  ShieldCheck,
  RefreshCw,
  ArrowUpRight,
  Server,
} from 'lucide-react';
import { api } from '../api';
import { KMIPStatus, ManagedKey, WALStatus } from '../types';

interface ClusterNode {
  id: string;
  hostname: string;
  address: string;
  role: string;
  status: string;
  last_heartbeat: string;
}

interface ClusterStatus {
  mode: string;
  node_id: string;
  is_leader: boolean;
  leader_id: string;
  node_count: number;
  healthy_count: number;
  nodes: ClusterNode[];
}

interface Props {
  onNavigate: (tab: string) => void;
}

export const OverviewPage: React.FC<Props> = ({ onNavigate }) => {
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [wal, setWal] = useState<WALStatus | null>(null);
  const [kmip, setKmip] = useState<KMIPStatus | null>(null);
  const [cluster, setCluster] = useState<ClusterStatus | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [k, w, km, cl] = await Promise.all([
        api.get<ManagedKey[]>('/kms/keys').catch(() => []),
        api.get<WALStatus>('/wal/status').catch(() => null),
        api.get<KMIPStatus>('/kmip/status').catch(() => null),
        api.get<ClusterStatus>('/cluster/status').catch(() => null),
      ]);
      setKeys(Array.isArray(k) ? k : []);
      setWal(w);
      setKmip(km);
      setCluster(cl);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const pqcCount = keys.filter((k) => k.is_pqc).length;
  const activeCount = keys.filter((k) => k.state === 'Active').length;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-semibold text-white">Platform Overview</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Unified Secrets Vault, Post-Quantum KMaaS, KMIP 1.4/2.1, and Encrypted Write-Ahead Log
          </p>
        </div>
        <button
          onClick={load}
          className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-300 flex items-center gap-2 transition"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Stat Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <div
          onClick={() => onNavigate('kms')}
          className="cursor-pointer bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 rounded-xl p-5 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>MANAGED KEYS (KMaaS)</span>
            <KeyRound className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-semibold text-white">{keys.length}</span>
            <span className="text-xs text-emerald-400">{activeCount} active</span>
          </div>
          <p className="text-xs text-slate-500 mt-2">Envelope-encrypted under barrier key</p>
        </div>

        <div
          onClick={() => onNavigate('kms')}
          className="cursor-pointer bg-slate-900/70 border border-slate-800 hover:border-purple-500/40 rounded-xl p-5 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>POST-QUANTUM KEYS</span>
            <Cpu className="w-4 h-4 text-purple-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-semibold text-white">{pqcCount}</span>
            <span className="text-xs text-purple-400">FIPS 203 / 204</span>
          </div>
          <p className="text-xs text-slate-500 mt-2">ML-KEM, ML-DSA &amp; X25519 hybrid</p>
        </div>

        <div
          onClick={() => onNavigate('kmip')}
          className="cursor-pointer bg-slate-900/70 border border-slate-800 hover:border-cyan-500/40 rounded-xl p-5 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>KMIP 1.4 / 2.1 SERVER</span>
            <Network className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-white">
              {kmip?.listening ? 'Online' : 'Offline'}
            </span>
            <span className="text-xs font-mono text-cyan-400">{kmip?.address || ':5696'}</span>
          </div>
          <p className="text-xs text-slate-500 mt-2">
            {kmip?.total_operations ?? 0} total TTLV operations · {kmip?.active_sessions ?? 0} active
          </p>
        </div>

        <div
          onClick={() => onNavigate('wal')}
          className="cursor-pointer bg-slate-900/70 border border-slate-800 hover:border-emerald-500/40 rounded-xl p-5 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>ENCRYPTED WAL</span>
            <HardDrive className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-semibold text-white">
              LSN {wal?.current_lsn ?? 0}
            </span>
            <span className="text-xs text-emerald-400">
              {wal?.enabled ? 'fsync + AEAD' : 'Disabled'}
            </span>
          </div>
          <p className="text-xs text-slate-500 mt-2 font-mono truncate">
            {wal?.last_hash ? `sha256:${wal.last_hash.slice(0, 16)}…` : 'Awaiting first mutation'}
          </p>
        </div>
      </div>

      {/* Live Cluster & HA Topology */}
      {cluster && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              Cluster &amp; High Availability ({cluster.healthy_count}/{cluster.node_count} healthy)
            </h3>
            <div className="flex items-center gap-2 text-xs">
              <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 font-mono text-slate-300">
                mode: {cluster.mode}
              </span>
              <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-mono">
                /healthz · /readyz ready
              </span>
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {(cluster.nodes || []).map((n) => (
              <div
                key={n.id}
                className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-white truncate">{n.id}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                        n.role === 'LEADER'
                          ? 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/30'
                          : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {n.role}
                    </span>
                  </div>
                  <div className="text-slate-500 font-mono mt-1">
                    {n.address} · heartbeat {new Date(n.last_heartbeat).toLocaleTimeString()}
                  </div>
                </div>
                <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0 ml-2" title={n.status} />
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Two-Column Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Recent Write-Ahead Log Entries
            </h3>
            <button
              onClick={() => onNavigate('wal')}
              className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
            >
              Inspect WAL <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          {!wal?.recent?.length ? (
            <p className="text-sm text-slate-500 py-8 text-center">
              No WAL mutations recorded yet. Create a KMS key or secret to see durable LSN records.
            </p>
          ) : (
            <div className="space-y-2">
              {wal.recent.slice(0, 6).map((e) => (
                <div
                  key={e.lsn}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 text-xs"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                      #{e.lsn}
                    </span>
                    <span className="font-medium text-slate-200">{e.op}</span>
                    <span className="text-slate-400 font-mono truncate">{e.resource}</span>
                  </div>
                  <span className="text-slate-500 font-mono shrink-0 ml-2">{e.hash}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-indigo-400" />
              Recent Managed Keys
            </h3>
            <button
              onClick={() => onNavigate('kms')}
              className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
            >
              Open KMS <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          {keys.length === 0 ? (
            <div className="text-center py-8">
              <p className="text-sm text-slate-500 mb-3">No keys created yet.</p>
              <button
                onClick={() => onNavigate('kms')}
                className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white transition"
              >
                Create Your First PQC Key
              </button>
            </div>
          ) : (
            <div className="space-y-2">
              {keys.slice(0, 6).map((k) => (
                <div
                  key={k.id}
                  onClick={() => onNavigate('kms')}
                  className="cursor-pointer flex items-center justify-between p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 hover:border-slate-700 text-xs transition"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="font-medium text-white truncate">{k.name}</span>
                    {k.is_pqc && (
                      <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-semibold">
                        PQC
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="font-mono text-slate-400">{k.algorithm}</span>
                    <span className="text-slate-500">v{k.current_version}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
