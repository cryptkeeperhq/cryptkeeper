import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  RefreshCw,
  ArrowUpRight,
  AlertTriangle,
  CheckCircle2,
  Network,
  KeyRound,
  Award,
  HardDrive,
  Server,
  ChevronRight,
  Plus,
  Database,
  Activity,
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

function relativeTime(iso?: string): string {
  if (!iso) return '—';
  const diff = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diff < 5) return 'just now';
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  return new Date(iso).toLocaleTimeString();
}

export const OverviewPage: React.FC<Props> = ({ onNavigate }) => {
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [wal, setWal] = useState<WALStatus | null>(null);
  const [kmip, setKmip] = useState<KMIPStatus | null>(null);
  const [cluster, setCluster] = useState<ClusterStatus | null>(null);
  const [certs, setCerts] = useState<IssuedCertificate[]>([]);
  const [quorum, setQuorum] = useState<QuorumReq[]>([]);
  const [sealed, setSealed] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [k, w, km, cl, cr, qr, sl] = await Promise.all([
        api.get<ManagedKey[]>('/kms/keys').catch(() => []),
        api.get<WALStatus>('/wal/status').catch(() => null),
        api.get<KMIPStatus>('/kmip/status').catch(() => null),
        api.get<ClusterStatus>('/cluster/status').catch(() => null),
        api.get<IssuedCertificate[]>('/pki/v2/certificates').catch(() => []),
        api.get<QuorumReq[]>('/quorum/requests').catch(() => []),
        api.get<{ sealed: boolean }>('/admin/seal/status').catch(() => ({ sealed: false })),
      ]);
      setKeys(Array.isArray(k) ? k : []);
      setWal(w);
      setKmip(km);
      setCluster(cl);
      setCerts(Array.isArray(cr) ? cr : []);
      setQuorum(Array.isArray(qr) ? qr : []);
      setSealed(!!sl?.sealed);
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
  const pqcActiveCount = activeKeys.filter((k) => k.is_pqc).length;
  const pqcPct = activeKeys.length > 0 ? Math.round((pqcActiveCount / activeKeys.length) * 100) : 0;

  const activeCerts = certs.filter((c) => !c.revoked);
  const pqcCerts = activeCerts.filter((c) => /ML-DSA|Hybrid|PQC/i.test(c.algorithm || '')).length;

  // Security Posture / Attention Queue items
  const manualRotationKeys = activeKeys.filter((k) => !k.rotation_interval_days);
  const pendingQuorum = quorum.filter((q) => q.status === 'pending');
  const expiringCerts = activeCerts.filter((c) => {
    const daysLeft = (new Date(c.not_after).getTime() - Date.now()) / (1000 * 60 * 60 * 24);
    return daysLeft <= 30;
  });

  const attentionCount =
    (manualRotationKeys.length > 0 ? 1 : 0) +
    (pendingQuorum.length > 0 ? 1 : 0) +
    (expiringCerts.length > 0 ? 1 : 0);

  // Cluster nodes
  const nodes = cluster?.nodes || [];
  const leaderNode = nodes.find((n) => n.role === 'LEADER') || nodes[0];
  const standbyNodes = nodes.filter((n) => n.id !== leaderNode?.id);

  // Donut chart geometry
  const totalKeys = Math.max(keys.length, 1);
  const r = 36;
  const circ = 2 * Math.PI * r;
  const activeFrac = (activeKeys.length / totalKeys) * circ;
  const deactFrac = (deactivatedKeys.length / totalKeys) * circ;
  const destFrac = (destroyedKeys.length / totalKeys) * circ;

  const kmipOps = kmip?.recent_operations || [];

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-white">Platform Overview</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Real-time cryptographic posture, high-availability cluster health, and key operations
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`px-2.5 py-1.5 rounded-lg border text-xs font-medium inline-flex items-center gap-1.5 ${
              sealed
                ? 'bg-amber-500/10 text-amber-400 border-amber-500/25'
                : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
            }`}
          >
            <span className={`w-1.5 h-1.5 rounded-full ${sealed ? 'bg-amber-400' : 'bg-emerald-400'}`} />
            {sealed ? 'Vault Sealed' : 'Vault Unsealed'}
          </span>
          <button
            onClick={load}
            className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-300 flex items-center gap-1.5 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            onClick={() => onNavigate('kms')}
            className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5 transition"
          >
            <Plus className="w-3.5 h-3.5" /> New Key
          </button>
        </div>
      </div>

      {/* ROW 1: 4 Executive KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <button
          onClick={() => onNavigate('kms')}
          className="text-left bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 rounded-xl p-4 transition group"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Active Keys</span>
            <KeyRound className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-white tabular-nums">{activeKeys.length}</span>
            <span className="text-xs text-slate-400 tabular-nums">{keys.length} total</span>
          </div>
          <div className="mt-2 pt-2 border-t border-slate-800/70 flex items-center justify-between text-xs text-slate-400">
            <span>{pqcActiveCount} Post-Quantum (FIPS 203/204)</span>
            <ChevronRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-indigo-400 transition" />
          </div>
        </button>

        <button
          onClick={() => onNavigate('pki')}
          className="text-left bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 rounded-xl p-4 transition group"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Active Certificates</span>
            <Award className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-white tabular-nums">{activeCerts.length}</span>
            <span className="text-xs text-slate-400 tabular-nums">{certs.length} issued</span>
          </div>
          <div className="mt-2 pt-2 border-t border-slate-800/70 flex items-center justify-between text-xs text-slate-400">
            <span>
              {pqcCerts} PQC Hybrid · {expiringCerts.length} expiring
            </span>
            <ChevronRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-indigo-400 transition" />
          </div>
        </button>

        <button
          onClick={() => onNavigate('kmip')}
          className="text-left bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 rounded-xl p-4 transition group"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">KMIP 1.4/2.1 Server</span>
            <Network className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-white tabular-nums">
              {kmip?.total_operations ?? 0}
            </span>
            <span
              className={`inline-flex items-center gap-1 text-xs font-medium ${
                kmip?.listening ? 'text-emerald-400' : 'text-slate-400'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  kmip?.listening ? 'bg-emerald-400' : 'bg-slate-500'
                }`}
              />
              {kmip?.listening ? 'Online' : 'Offline'}
            </span>
          </div>
          <div className="mt-2 pt-2 border-t border-slate-800/70 flex items-center justify-between text-xs text-slate-400">
            <span>mTLS TTLV on {kmip?.address || ':5696'}</span>
            <ChevronRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-indigo-400 transition" />
          </div>
        </button>

        <button
          onClick={() => onNavigate('wal')}
          className="text-left bg-slate-900/70 border border-slate-800 hover:border-indigo-500/40 rounded-xl p-4 transition group"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Encrypted WAL Ledger</span>
            <HardDrive className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-white tabular-nums">
              LSN #{wal?.current_lsn ?? 0}
            </span>
            <span className="text-xs text-slate-400 tabular-nums">
              {((wal?.total_bytes ?? 0) / 1024).toFixed(1)} KB
            </span>
          </div>
          <div className="mt-2 pt-2 border-t border-slate-800/70 flex items-center justify-between text-xs text-slate-400">
            <span>Cluster-wide · AES-256-GCM + SHA-256</span>
            <ChevronRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-indigo-400 transition shrink-0" />
          </div>
        </button>
      </div>

      {/* ROW 2: HA Cluster Topology (8 cols) + Security Posture (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Enterprise HA Cluster Topology */}
        <div className="xl:col-span-8 bg-slate-900/70 border border-slate-800 rounded-xl flex flex-col overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Server className="w-4 h-4 text-indigo-400" />
              <h3 className="text-sm font-semibold text-white">High-Availability Cluster</h3>
              <span className="px-2 py-0.5 rounded-md bg-slate-800 text-slate-300 text-[11px] font-medium">
                {cluster?.mode || 'postgres-ha'}
              </span>
            </div>
            <div className="flex items-center gap-3 text-xs">
              <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                {cluster ? `${cluster.healthy_count}/${cluster.node_count} Ready` : 'Standalone'}
              </span>
              <span className="text-slate-500 hidden sm:inline">/healthz · /readyz</span>
            </div>
          </div>

          <div className="p-5 space-y-5 flex-1">
            {/* Clean Architecture Flow: Leader -> PostgreSQL HA -> Standby */}
            <div className="grid grid-cols-1 md:grid-cols-11 gap-3 items-center">
              {/* Primary / Leader Node */}
              <div className="md:col-span-4 p-4 rounded-xl bg-slate-950 border border-emerald-500/35 relative">
                <div className="flex items-center justify-between gap-2 mb-2">
                  <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/25 text-[10px] font-semibold uppercase tracking-wider">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" /> Leader
                  </span>
                  <span className="text-[11px] text-slate-400 tabular-nums">
                    {leaderNode ? relativeTime(leaderNode.last_heartbeat) : 'active'}
                  </span>
                </div>
                <div className="text-xs font-semibold text-white truncate" title={leaderNode?.id}>
                  {leaderNode?.id || 'local-node'}
                </div>
                <div className="text-[11px] text-slate-400 mt-1">
                  Active writer · Rotation &amp; ACME scheduler
                </div>
              </div>

              {/* Shared State / Coordination Connector */}
              <div className="md:col-span-3 flex flex-col items-center justify-center py-2">
                <div className="w-full flex items-center gap-1.5">
                  <div className="h-px flex-1 bg-slate-700" />
                  <div className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center gap-1.5 text-[11px] font-medium text-slate-300 shrink-0">
                    <Database className="w-3.5 h-3.5 text-indigo-400" />
                    <span>Shared Store</span>
                  </div>
                  <div className="h-px flex-1 bg-slate-700" />
                </div>
                <span className="text-[10px] text-slate-500 mt-1">Advisory Lock · Auto-Failover</span>
              </div>

              {/* Standby Node(s) */}
              <div className="md:col-span-4">
                {standbyNodes.length > 0 ? (
                  <div className="p-4 rounded-xl bg-slate-950 border border-slate-800">
                    <div className="flex items-center justify-between gap-2 mb-2">
                      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-indigo-500/15 text-indigo-400 border border-indigo-500/25 text-[10px] font-semibold uppercase tracking-wider">
                        Standby {standbyNodes.length > 1 ? `(${standbyNodes.length})` : ''}
                      </span>
                      <span className="text-[11px] text-slate-400 tabular-nums">
                        {relativeTime(standbyNodes[0].last_heartbeat)}
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-white truncate" title={standbyNodes[0].id}>
                      {standbyNodes[0].id}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">
                      Hot standby · Serving API &amp; KMIP traffic
                    </div>
                  </div>
                ) : (
                  <div className="p-4 rounded-xl bg-slate-950 border border-dashed border-slate-800 text-center">
                    <div className="text-xs font-medium text-slate-400">Single Replica</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      Scale to ≥2 replicas for automatic HA failover
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Scalable Node Inventory Table */}
            {nodes.length > 0 && (
              <div className="border border-slate-800 rounded-xl overflow-hidden">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-950/70 border-b border-slate-800 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      <th className="py-2 px-3.5">Node / Pod</th>
                      <th className="py-2 px-3.5">Role</th>
                      <th className="py-2 px-3.5">Status</th>
                      <th className="py-2 px-3.5 text-right">Heartbeat</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {nodes.map((n) => (
                      <tr key={n.id} className="hover:bg-slate-800/40 transition">
                        <td className="py-2.5 px-3.5 font-medium text-white truncate max-w-[260px]">
                          {n.id}
                        </td>
                        <td className="py-2.5 px-3.5">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                              n.role === 'LEADER'
                                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                                : 'bg-slate-800 text-slate-300 border-slate-700'
                            }`}
                          >
                            {n.role}
                          </span>
                        </td>
                        <td className="py-2.5 px-3.5">
                          <span className="inline-flex items-center gap-1.5 text-emerald-400">
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                            {n.status || 'healthy'}
                          </span>
                        </td>
                        <td className="py-2.5 px-3.5 text-right text-slate-400 tabular-nums">
                          {relativeTime(n.last_heartbeat)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* Security Posture & Action Items */}
        <div className="xl:col-span-4 bg-slate-900/70 border border-slate-800 rounded-xl flex flex-col justify-between overflow-hidden">
          <div>
            <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
              <div className="flex items-center gap-2">
                {attentionCount > 0 ? (
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                ) : (
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                )}
                <h3 className="text-sm font-semibold text-white">Security Posture</h3>
              </div>
              <span
                className={`px-2 py-0.5 rounded-full text-[11px] font-medium border ${
                  attentionCount > 0
                    ? 'bg-amber-500/10 text-amber-400 border-amber-500/25'
                    : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
                }`}
              >
                {attentionCount > 0 ? `${attentionCount} Action Item${attentionCount > 1 ? 's' : ''}` : 'All Clear'}
              </span>
            </div>

            <div className="divide-y divide-slate-800/70">
              {attentionCount === 0 ? (
                <div className="p-5 text-xs text-slate-400 leading-relaxed">
                  All active keys have automated rotation policies, no certificates expire within 30 days, and no dual-control quorum approvals are pending.
                </div>
              ) : (
                <>
                  {pendingQuorum.length > 0 && (
                    <button
                      onClick={() => onNavigate('access')}
                      className="w-full text-left px-5 py-3.5 hover:bg-slate-800/40 transition flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-white flex items-center gap-2">
                          <span className="w-1.5 h-1.5 rounded-full bg-red-400 shrink-0" />
                          {pendingQuorum.length} pending Quorum approval(s)
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5 truncate pl-3.5">
                          {pendingQuorum.map((q) => q.resource_name).join(', ')}
                        </div>
                      </div>
                      <ChevronRight className="w-4 h-4 text-slate-500 shrink-0" />
                    </button>
                  )}

                  {manualRotationKeys.length > 0 && (
                    <button
                      onClick={() => onNavigate('kms')}
                      className="w-full text-left px-5 py-3.5 hover:bg-slate-800/40 transition flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-white flex items-center gap-2">
                          <span className="w-1.5 h-1.5 rounded-full bg-amber-400 shrink-0" />
                          {manualRotationKeys.length} active key(s) on manual rotation
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5 truncate pl-3.5">
                          {manualRotationKeys
                            .slice(0, 3)
                            .map((k) => k.name)
                            .join(', ')}
                        </div>
                      </div>
                      <ChevronRight className="w-4 h-4 text-slate-500 shrink-0" />
                    </button>
                  )}

                  {expiringCerts.length > 0 && (
                    <button
                      onClick={() => onNavigate('pki')}
                      className="w-full text-left px-5 py-3.5 hover:bg-slate-800/40 transition flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-white flex items-center gap-2">
                          <span className="w-1.5 h-1.5 rounded-full bg-amber-400 shrink-0" />
                          {expiringCerts.length} certificate(s) expiring within 30d
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5 truncate pl-3.5">
                          {expiringCerts.map((c) => c.common_name).join(', ')}
                        </div>
                      </div>
                      <ChevronRight className="w-4 h-4 text-slate-500 shrink-0" />
                    </button>
                  )}
                </>
              )}
            </div>
          </div>

          <div className="px-5 py-3.5 border-t border-slate-800/80 bg-slate-950/60 space-y-1.5 text-xs">
            <div className="flex items-center justify-between text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className={`w-3.5 h-3.5 ${wal?.enabled ? 'text-emerald-400' : 'text-slate-500'}`} /> WAL AEAD Encryption
              </span>
              <span className={`font-medium ${wal?.enabled ? 'text-emerald-400' : 'text-slate-400'}`}>
                {wal?.enabled ? 'Enabled' : 'Disabled'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className={`w-3.5 h-3.5 ${kmip?.listening ? 'text-emerald-400' : 'text-slate-500'}`} /> KMIP Mutual TLS
              </span>
              <span className={`font-medium ${kmip?.listening ? 'text-emerald-400' : 'text-slate-400'}`}>
                {kmip?.listening ? 'Enforced' : 'Offline'}
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> Compromised Keys
              </span>
              <span className={`font-medium ${keys.some((k) => k.state === 'Compromised') ? 'text-red-400' : 'text-emerald-400'}`}>
                {keys.filter((k) => k.state === 'Compromised').length}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* ROW 3: Key Inventory & PQC Readiness (5 cols) + Recent KMIP Operations (7 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Key Inventory Breakdown */}
        <div className="xl:col-span-5 bg-slate-900/70 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-indigo-400" />
              Key Inventory &amp; PQC Readiness
            </h3>
            <button
              onClick={() => onNavigate('kms')}
              className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
            >
              Manage <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="flex items-center gap-6">
            <svg width="92" height="92" viewBox="0 0 92 92" className="shrink-0 -rotate-90">
              <circle cx="46" cy="46" r={r} fill="none" stroke="rgba(148,163,184,0.18)" strokeWidth="9" />
              {keys.length > 0 && (
                <>
                  <circle
                    cx="46"
                    cy="46"
                    r={r}
                    fill="none"
                    stroke="#10b981"
                    strokeWidth="9"
                    strokeDasharray={`${activeFrac} ${circ}`}
                    strokeDashoffset="0"
                  />
                  <circle
                    cx="46"
                    cy="46"
                    r={r}
                    fill="none"
                    stroke="#f59e0b"
                    strokeWidth="9"
                    strokeDasharray={`${deactFrac} ${circ}`}
                    strokeDashoffset={-activeFrac}
                  />
                  <circle
                    cx="46"
                    cy="46"
                    r={r}
                    fill="none"
                    stroke="#ef4444"
                    strokeWidth="9"
                    strokeDasharray={`${destFrac} ${circ}`}
                    strokeDashoffset={-(activeFrac + deactFrac)}
                  />
                </>
              )}
              <text
                x="46"
                y="51"
                textAnchor="middle"
                className="fill-current text-white font-semibold text-base rotate-90 origin-center tabular-nums"
              >
                {keys.length}
              </text>
            </svg>

            <div className="space-y-2 text-xs flex-1">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="w-2 h-2 rounded-full bg-emerald-500" /> Active
                </span>
                <span className="font-semibold text-white tabular-nums">{activeKeys.length}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="w-2 h-2 rounded-full bg-amber-500" /> Deactivated
                </span>
                <span className="font-semibold text-white tabular-nums">{deactivatedKeys.length}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="w-2 h-2 rounded-full bg-red-500" /> Destroyed
                </span>
                <span className="font-semibold text-white tabular-nums">{destroyedKeys.length}</span>
              </div>
            </div>
          </div>

          {/* Real PQC Readiness Meter */}
          <div className="pt-3 border-t border-slate-800/80 space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400">Post-Quantum Coverage (Active Keys)</span>
              <span className="font-semibold text-indigo-400 tabular-nums">{pqcPct}%</span>
            </div>
            <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden">
              <div
                className="h-full rounded-full bg-indigo-600 transition-all duration-300"
                style={{ width: `${pqcPct}%` }}
              />
            </div>
          </div>
        </div>

        {/* Live KMIP Operations Table (real data, no dummy charts) */}
        <div className="xl:col-span-7 bg-slate-900/70 border border-slate-800 rounded-xl flex flex-col overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-indigo-400" />
              <h3 className="text-sm font-semibold text-white">Recent KMIP Operations</h3>
              <span className="text-xs text-slate-400 tabular-nums">({kmip?.total_operations ?? 0} total)</span>
            </div>
            <button
              onClick={() => onNavigate('kmip')}
              className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
            >
              KMIP Console <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {kmipOps.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400 flex-1 flex flex-col items-center justify-center">
              <Network className="w-6 h-6 text-slate-500 mb-2" />
              No KMIP operations recorded yet. Connect any mTLS KMIP client to{' '}
              <span className="text-slate-300 font-medium">{kmip?.address || ':5696'}</span>.
            </div>
          ) : (
            <div className="overflow-x-auto flex-1">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800/80 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="py-2.5 px-5">Operation</th>
                    <th className="py-2.5 px-4">Client Identity</th>
                    <th className="py-2.5 px-4">Status</th>
                    <th className="py-2.5 px-5 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {kmipOps.slice(0, 5).map((op, i) => (
                    <tr
                      key={i}
                      onClick={() => onNavigate('kmip')}
                      className="cursor-pointer hover:bg-slate-800/40 transition"
                    >
                      <td className="py-2.5 px-5 font-medium text-white">{op.operation}</td>
                      <td className="py-2.5 px-4 text-slate-300">{op.client}</td>
                      <td className="py-2.5 px-4">
                        <span
                          className={`inline-flex items-center gap-1.5 font-medium ${
                            op.status === 'Success' ? 'text-emerald-400' : 'text-red-400'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              op.status === 'Success' ? 'bg-emerald-400' : 'bg-red-400'
                            }`}
                          />
                          {op.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-5 text-right text-slate-400 tabular-nums">
                        {op.timestamp ? relativeTime(op.timestamp) : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* ROW 4: Recent Activity Tables (WAL Audit + Managed Keys) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Recent WAL Audit Events */}
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Recent Audit Events
            </h3>
            <button
              onClick={() => onNavigate('wal')}
              className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
            >
              View Ledger <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          {!wal?.recent?.length ? (
            <p className="text-xs text-slate-500 py-8 text-center">No WAL mutations recorded yet.</p>
          ) : (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800/80 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="py-2.5 px-4 w-16">LSN</th>
                  <th className="py-2.5 px-3">Action</th>
                  <th className="py-2.5 px-3">Resource</th>
                  <th className="py-2.5 px-4 text-right">Actor</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {wal.recent.slice(0, 6).map((e) => (
                  <tr
                    key={e.lsn}
                    onClick={() => onNavigate('wal')}
                    className="cursor-pointer hover:bg-slate-800/40 transition"
                  >
                    <td className="py-2.5 px-4 text-slate-400 tabular-nums">#{e.lsn}</td>
                    <td className="py-2.5 px-3 font-medium text-white whitespace-nowrap">{e.op}</td>
                    <td className="py-2.5 px-3 text-slate-400 truncate max-w-[180px]">{e.resource}</td>
                    <td className="py-2.5 px-4 text-right text-slate-300 whitespace-nowrap">
                      {e.actor || 'system'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {/* Recent Managed Keys */}
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-indigo-400" />
              Recent Managed Keys
            </h3>
            <button
              onClick={() => onNavigate('kms')}
              className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
            >
              View All Keys <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          {keys.length === 0 ? (
            <div className="text-center py-8">
              <p className="text-xs text-slate-500 mb-3">No keys created yet.</p>
              <button
                onClick={() => onNavigate('kms')}
                className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white transition"
              >
                Create Your First PQC Key
              </button>
            </div>
          ) : (
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800/80 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="py-2.5 px-4">Key Name</th>
                  <th className="py-2.5 px-3">Algorithm</th>
                  <th className="py-2.5 px-3">State</th>
                  <th className="py-2.5 px-4 text-right">Ver</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {keys.slice(0, 6).map((k) => (
                  <tr
                    key={k.id}
                    onClick={() => onNavigate('kms')}
                    className="cursor-pointer hover:bg-slate-800/40 transition"
                  >
                    <td className="py-2.5 px-4 font-medium text-white truncate max-w-[190px]">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate">{k.name}</span>
                        {k.is_pqc && (
                          <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-400 border border-indigo-500/25 text-[10px] font-semibold shrink-0">
                            PQC
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{k.algorithm}</td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`inline-flex items-center gap-1.5 font-medium ${
                          k.state === 'Active'
                            ? 'text-emerald-400'
                            : k.state === 'Destroyed'
                            ? 'text-red-400'
                            : 'text-amber-400'
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            k.state === 'Active'
                              ? 'bg-emerald-400'
                              : k.state === 'Destroyed'
                              ? 'bg-red-400'
                              : 'bg-amber-400'
                          }`}
                        />
                        {k.state}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right text-slate-400 tabular-nums">
                      v{k.current_version}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
};
