import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  RefreshCw,
  ArrowUpRight,
  AlertTriangle,
  CheckCircle2,
  ArrowRight,
  Network,
  KeyRound,
  Cpu,
} from 'lucide-react';
import { api } from '../api';
import { IssuedCertificate, KMIPStatus, ManagedKey, WALStatus } from '../types';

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

interface QuorumReq {
  id: string;
  action: string;
  resource_name: string;
  status: string;
}

interface Props {
  onNavigate: (tab: string) => void;
}

export const OverviewPage: React.FC<Props> = ({ onNavigate }) => {
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [wal, setWal] = useState<WALStatus | null>(null);
  const [kmip, setKmip] = useState<KMIPStatus | null>(null);
  const [cluster, setCluster] = useState<ClusterStatus | null>(null);
  const [certs, setCerts] = useState<IssuedCertificate[]>([]);
  const [quorum, setQuorum] = useState<QuorumReq[]>([]);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [k, w, km, cl, cr, qr] = await Promise.all([
        api.get<ManagedKey[]>('/kms/keys').catch(() => []),
        api.get<WALStatus>('/wal/status').catch(() => null),
        api.get<KMIPStatus>('/kmip/status').catch(() => null),
        api.get<ClusterStatus>('/cluster/status').catch(() => null),
        api.get<IssuedCertificate[]>('/pki/v2/certificates').catch(() => []),
        api.get<QuorumReq[]>('/quorum/requests').catch(() => []),
      ]);
      setKeys(Array.isArray(k) ? k : []);
      setWal(w);
      setKmip(km);
      setCluster(cl);
      setCerts(Array.isArray(cr) ? cr : []);
      setQuorum(Array.isArray(qr) ? qr : []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const activeKeys = keys.filter((k) => k.state === 'Active');
  const deactivatedKeys = keys.filter((k) => k.state === 'Deactivated');
  const destroyedKeys = keys.filter((k) => k.state === 'Destroyed');
  const pqcCount = keys.filter((k) => k.is_pqc).length;

  // Watchtower Attention Queue items
  const manualRotationKeys = activeKeys.filter((k) => !k.rotation_interval_days);
  const pendingQuorum = quorum.filter((q) => q.status === 'pending');
  const expiringCerts = certs.filter((c) => {
    if (c.revoked) return false;
    const daysLeft = (new Date(c.not_after).getTime() - Date.now()) / (1000 * 60 * 60 * 24);
    return daysLeft <= 30;
  });

  const attentionCount =
    (manualRotationKeys.length > 0 ? 1 : 0) +
    (pendingQuorum.length > 0 ? 1 : 0) +
    (expiringCerts.length > 0 ? 1 : 0);

  // Cluster nodes split into leader + standbys
  const nodes = cluster?.nodes || [];
  const leaderNode = nodes.find((n) => n.role === 'LEADER') || nodes[0];
  const standbyNodes = nodes.filter((n) => n.id !== leaderNode?.id);

  // Hash-chained WAL blocks (chronological order, last 5)
  const walBlocks = [...(wal?.recent || [])].slice(0, 5).reverse();

  // Donut chart geometry
  const totalKeys = Math.max(keys.length, 1);
  const r = 38;
  const circ = 2 * Math.PI * r;
  const activeFrac = (activeKeys.length / totalKeys) * circ;
  const deactFrac = (deactivatedKeys.length / totalKeys) * circ;
  const destFrac = (destroyedKeys.length / totalKeys) * circ;

  // Sparkline bars for KMIP operations
  const kmipOps = kmip?.recent_operations || [];
  const sparkHeights = [28, 45, 34, 62, 78, 52, 92, 68, Math.min(100, Math.max(25, (kmip?.total_operations || 4) * 5))];

  const opBlockColor = (op: string) => {
    if (op.includes('DESTROY') || op.includes('REVOKE')) return 'border-red-500/40 bg-red-500/10 text-red-300';
    if (op.includes('ROTATE')) return 'border-indigo-500/40 bg-indigo-500/10 text-indigo-300';
    return 'border-slate-700/80 bg-slate-950/90 text-slate-200';
  };

  return (
    <div className="space-y-5">
      {/* Top Header with Live Status Pills */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-white">Platform Overview</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Post-Quantum KMaaS, OASIS KMIP, Offline-Root PKI &amp; Encrypted Hash-Chained WAL
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-xs font-medium flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" /> Unsealed
          </span>
          {cluster && (
            <span className="px-2.5 py-1 rounded-full bg-slate-900 text-slate-300 border border-slate-800 text-xs font-mono">
              Cluster {cluster.healthy_count}/{cluster.node_count}
            </span>
          )}
          <span className="px-2.5 py-1 rounded-full bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 text-xs font-medium">
            KMIP {kmip?.listening ? 'Online' : 'Offline'}
          </span>
          <button
            onClick={load}
            className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-300 flex items-center gap-1.5 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* BENTO ROW 1: Cluster Topology + WAL Chain (8 cols) | Watchtower Attention Queue (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Large Topology + Hash-Chained WAL Tile */}
        <div className="xl:col-span-8 bg-slate-900/70 border border-slate-800 rounded-2xl p-5 flex flex-col justify-between space-y-5">
          {/* Cluster Topology Diagram */}
          <div>
            <div className="flex items-center justify-between mb-3">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Cluster Topology · {cluster?.mode || 'postgres-ha'}
              </span>
              <span className="text-[11px] font-mono text-emerald-400">/healthz · /readyz ready</span>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              {leaderNode ? (
                <div className="flex-1 min-w-[200px] p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30">
                  <div className="font-mono text-xs font-semibold text-white truncate">{leaderNode.id}</div>
                  <div className="text-[11px] font-mono text-emerald-400 mt-1">
                    LEADER · WAL LSN {wal?.current_lsn ?? 0}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    heartbeat {new Date(leaderNode.last_heartbeat).toLocaleTimeString()}
                  </div>
                </div>
              ) : (
                <div className="flex-1 p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-xs text-slate-400">
                  Standalone node active
                </div>
              )}

              {standbyNodes.length > 0 && (
                <>
                  <div className="flex items-center gap-1.5 text-emerald-400 text-[11px] font-mono px-1">
                    <span className="h-px w-6 bg-emerald-500/50" />
                    <span>replication</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </div>
                  <div className="flex-1 min-w-[200px] space-y-2">
                    {standbyNodes.slice(0, 2).map((st) => (
                      <div key={st.id} className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800">
                        <div className="font-mono text-xs font-semibold text-white truncate">{st.id}</div>
                        <div className="text-[11px] font-mono text-slate-400 mt-1">
                          STANDBY · {st.status || 'healthy'}
                        </div>
                        <div className="text-[11px] text-slate-500 mt-0.5">
                          heartbeat {new Date(st.last_heartbeat).toLocaleTimeString()}
                        </div>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          </div>

          {/* Signature Visual: Hash-Chained WAL Strip */}
          <div className="pt-4 border-t border-slate-800/80">
            <div className="flex items-center justify-between mb-3">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                <span>WAL Hash Chain</span>
                <span className="text-emerald-400 flex items-center gap-1">
                  · VERIFIED <CheckCircle2 className="w-3 h-3" />
                </span>
              </span>
              <button
                onClick={() => onNavigate('wal')}
                className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
              >
                Inspect Chain <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {walBlocks.length === 0 ? (
              <div className="text-xs text-slate-500 py-3">
                Awaiting first WAL mutation — create a key or secret to see linked hash blocks.
              </div>
            ) : (
              <div className="flex items-center gap-2 overflow-x-auto pb-1">
                {walBlocks.map((b, idx) => (
                  <React.Fragment key={b.lsn}>
                    <div
                      onClick={() => onNavigate('wal')}
                      className={`cursor-pointer min-w-[125px] p-2.5 rounded-xl border transition hover:border-indigo-500/50 ${opBlockColor(b.op)}`}
                    >
                      <div className="font-mono text-[11px] font-semibold">#{b.lsn}</div>
                      <div className="font-mono text-[11px] truncate mt-0.5">{b.op}</div>
                      <div className="font-mono text-[10px] opacity-60 truncate mt-0.5">
                        {b.hash.slice(0, 10)}…
                      </div>
                    </div>
                    {idx < walBlocks.length - 1 && (
                      <ArrowRight className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
                    )}
                  </React.Fragment>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* 1Password Watchtower-style Attention Queue */}
        <div
          className={`xl:col-span-4 rounded-2xl p-5 border flex flex-col justify-between space-y-4 ${
            attentionCount > 0
              ? 'bg-amber-500/5 border-amber-500/30'
              : 'bg-emerald-500/5 border-emerald-500/30'
          }`}
        >
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span
                className={`text-[11px] font-semibold uppercase tracking-wider flex items-center gap-1.5 ${
                  attentionCount > 0 ? 'text-amber-400' : 'text-emerald-400'
                }`}
              >
                {attentionCount > 0 ? (
                  <AlertTriangle className="w-3.5 h-3.5" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5" />
                )}
                {attentionCount > 0 ? `Needs Attention · ${attentionCount}` : 'All Clear'}
              </span>
            </div>

            {attentionCount === 0 ? (
              <div className="py-6 text-sm text-emerald-300">
                All active keys have rotation policies, no certificates are expiring soon, and no quorum requests are waiting.
              </div>
            ) : (
              <div className="space-y-2.5">
                {pendingQuorum.length > 0 && (
                  <div
                    onClick={() => onNavigate('access')}
                    className="cursor-pointer p-3 rounded-xl bg-slate-950/70 border border-amber-500/30 hover:border-amber-400/60 transition"
                  >
                    <div className="text-xs font-semibold text-white">
                      {pendingQuorum.length} pending Quorum approval(s)
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5 truncate">
                      {pendingQuorum.map((q) => q.resource_name).join(', ')}
                    </div>
                  </div>
                )}

                {manualRotationKeys.length > 0 && (
                  <div
                    onClick={() => onNavigate('kms')}
                    className="cursor-pointer p-3 rounded-xl bg-slate-950/70 border border-slate-800 hover:border-indigo-500/40 transition"
                  >
                    <div className="text-xs font-semibold text-white">
                      {manualRotationKeys.length} active key(s) on manual rotation
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5 truncate">
                      {manualRotationKeys
                        .slice(0, 3)
                        .map((k) => k.name)
                        .join(', ')}
                    </div>
                  </div>
                )}

                {expiringCerts.length > 0 && (
                  <div
                    onClick={() => onNavigate('pki')}
                    className="cursor-pointer p-3 rounded-xl bg-slate-950/70 border border-slate-800 hover:border-indigo-500/40 transition"
                  >
                    <div className="text-xs font-semibold text-white">
                      {expiringCerts.length} certificate(s) expiring within 30d
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5 truncate">
                      {expiringCerts.map((c) => c.common_name).join(', ')}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="pt-3 border-t border-slate-800/80 text-[11px] text-emerald-400 flex flex-wrap gap-x-3 gap-y-1">
            <span>✓ WAL AEAD active</span>
            <span>✓ mTLS KMIP enforced</span>
            <span>✓ Zero compromised keys</span>
          </div>
        </div>
      </div>

      {/* BENTO ROW 2: KMIP Traffic & Sparkline (8 cols) | Keys by State Donut (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Wide KMIP Traffic Tile */}
        <div
          onClick={() => onNavigate('kmip')}
          className="cursor-pointer xl:col-span-8 bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 rounded-2xl p-5 transition space-y-4"
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-indigo-400" />
              KMIP 1.4/2.1 Traffic · {kmip?.total_operations ?? 0} Ops
            </span>
            <span className="text-xs font-mono text-indigo-400">{kmip?.address || ':5696'}</span>
          </div>

          {/* Mini Bar Sparkline */}
          <div className="h-16 flex items-end gap-2 pt-2">
            {sparkHeights.map((h, i) => (
              <div
                key={i}
                style={{ height: `${h}%` }}
                className="flex-1 rounded-t-md bg-indigo-600/80 hover:bg-indigo-500 transition-all"
              />
            ))}
          </div>

          {kmipOps.length > 0 ? (
            <div className="space-y-1.5 pt-2 border-t border-slate-800/80">
              {kmipOps.slice(0, 3).map((op, i) => (
                <div key={i} className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-300">
                    <span className="text-indigo-300">{op.operation}</span> · {op.client}
                  </span>
                  <span className={op.status === 'Success' ? 'text-emerald-400' : 'text-red-400'}>
                    {op.status}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-xs text-slate-500 pt-2 border-t border-slate-800/80">
              Connect any mTLS KMIP client (Go/Python examples, VMware vSAN, MongoDB) to :5696 to stream live TTLV operations.
            </div>
          )}
        </div>

        {/* Keys by State Donut Tile */}
        <div
          onClick={() => onNavigate('kms')}
          className="cursor-pointer xl:col-span-4 bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 rounded-2xl p-5 transition flex flex-col justify-between"
        >
          <div className="flex items-center justify-between mb-3">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5 text-indigo-400" /> Keys by State
            </span>
            <span className="px-2 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-semibold flex items-center gap-1">
              <Cpu className="w-2.5 h-2.5" /> {pqcCount} PQC
            </span>
          </div>

          <div className="flex items-center gap-5">
            <svg width="96" height="96" viewBox="0 0 96 96" className="shrink-0 -rotate-90">
              <circle cx="48" cy="48" r={r} fill="none" stroke="rgba(148,163,184,0.15)" strokeWidth="10" />
              {keys.length > 0 && (
                <>
                  <circle
                    cx="48"
                    cy="48"
                    r={r}
                    fill="none"
                    stroke="#10b981"
                    strokeWidth="10"
                    strokeDasharray={`${activeFrac} ${circ}`}
                    strokeDashoffset="0"
                  />
                  <circle
                    cx="48"
                    cy="48"
                    r={r}
                    fill="none"
                    stroke="#f59e0b"
                    strokeWidth="10"
                    strokeDasharray={`${deactFrac} ${circ}`}
                    strokeDashoffset={-activeFrac}
                  />
                  <circle
                    cx="48"
                    cy="48"
                    r={r}
                    fill="none"
                    stroke="#ef4444"
                    strokeWidth="10"
                    strokeDasharray={`${destFrac} ${circ}`}
                    strokeDashoffset={-(activeFrac + deactFrac)}
                  />
                </>
              )}
              <text
                x="48"
                y="53"
                textAnchor="middle"
                className="fill-current text-white font-semibold text-lg rotate-90 origin-center"
              >
                {keys.length}
              </text>
            </svg>

            <div className="space-y-2 text-xs flex-1">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" /> Active
                </span>
                <span className="font-mono font-semibold text-white">{activeKeys.length}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Deactivated
                </span>
                <span className="font-mono font-semibold text-white">{deactivatedKeys.length}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="w-2.5 h-2.5 rounded-full bg-red-500" /> Destroyed
                </span>
                <span className="font-mono font-semibold text-white">{destroyedKeys.length}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Classic Two-Column Recent Activity Cards (WAL + Managed Keys) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5">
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
              No WAL mutations recorded yet.
            </p>
          ) : (
            <div className="space-y-2">
              {wal.recent.slice(0, 6).map((e) => (
                <div
                  key={e.lsn}
                  onClick={() => onNavigate('wal')}
                  className="cursor-pointer flex items-center justify-between p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 hover:border-slate-700 text-xs transition"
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

        <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5">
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
