import React, { useEffect, useState } from 'react';
import { HardDrive, ShieldCheck, AlertTriangle, RefreshCw, ArrowRight, User, CheckCircle2 } from 'lucide-react';
import { api } from '../api';
import { AuditLogItem, WALStatus, WALVerifyResult } from '../types';

export const WalAuditPage: React.FC = () => {
  const [wal, setWal] = useState<WALStatus | null>(null);
  const [verify, setVerify] = useState<WALVerifyResult | null>(null);
  const [audits, setAudits] = useState<AuditLogItem[]>([]);
  const [verifying, setVerifying] = useState(false);

  const load = async () => {
    const [w, a] = await Promise.all([
      api.get<WALStatus>('/wal/status').catch(() => null),
      api.get<AuditLogItem[]>('/audit-logs').catch(() => []),
    ]);
    setWal(w);
    setAudits(Array.isArray(a) ? a : []);
  };

  useEffect(() => {
    load();
  }, []);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await api.post<WALVerifyResult>('/wal/verify');
      setVerify(res);
    } finally {
      setVerifying(false);
    }
  };

  const chainBlocks = [...(wal?.recent || [])].slice(0, 7).reverse();

  const blockStyle = (op: string) => {
    if (op.includes('DESTROY') || op.includes('REVOKE')) return 'border-red-500/40 bg-red-500/10 text-red-300';
    if (op.includes('ROTATE') || op.includes('QUORUM')) return 'border-indigo-500/40 bg-indigo-500/10 text-indigo-300';
    return 'border-slate-800 bg-slate-950 text-slate-200';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Encrypted WAL &amp; Immutable Audit Chain</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Every mutation is CRC32-checksummed, AES-256-GCM encrypted, and SHA-256 hash-chained on disk
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={load}
            className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300 flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          <button
            onClick={handleVerify}
            disabled={verifying}
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white flex items-center gap-2"
          >
            <ShieldCheck className="w-4 h-4" />
            {verifying ? 'Verifying Chain...' : 'Verify WAL Integrity'}
          </button>
        </div>
      </div>

      {verify && (
        <div
          className={`p-4 rounded-xl border text-sm flex items-start gap-3 ${
            verify.valid
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-red-500/10 border-red-500/30 text-red-300'
          }`}
        >
          {verify.valid ? (
            <ShieldCheck className="w-5 h-5 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
          )}
          <div>
            <div className="font-semibold">
              {verify.valid
                ? `WAL Cryptographic Verification Passed (${verify.records_checked} records across ${verify.segments} segment(s))`
                : `WAL Integrity Failure: ${verify.error}`}
            </div>
            {verify.last_hash && (
              <div className="font-mono text-xs opacity-80 mt-1 break-all">
                Chain Tip (LSN {verify.last_lsn}): {verify.last_hash}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Signature Visual: Hash-Chained WAL Blocks */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-emerald-400" />
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Live Hash-Chained Audit Blocks (LSN #{wal?.current_lsn ?? 0})
            </span>
          </div>
          <span className="px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[11px] font-medium flex items-center gap-1">
            <CheckCircle2 className="w-3 h-3" /> {verify ? (verify.valid ? 'Chain Verified' : 'Tamper Detected') : 'AES-256-GCM + SHA-256 Linked'}
          </span>
        </div>

        {chainBlocks.length === 0 ? (
          <p className="text-xs text-slate-500 py-4">No WAL blocks recorded on this node yet.</p>
        ) : (
          <div className="flex items-center gap-2 overflow-x-auto pb-2">
            {chainBlocks.map((b, idx) => (
              <React.Fragment key={b.lsn}>
                <div className={`min-w-[155px] p-3 rounded-xl border ${blockStyle(b.op)}`}>
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="font-semibold">#{b.lsn}</span>
                    <span className="opacity-70">{b.actor || 'system'}</span>
                  </div>
                  <div className="font-mono text-xs font-semibold truncate mt-1">{b.op}</div>
                  <div className="font-mono text-[10px] opacity-75 truncate mt-0.5">{b.resource}</div>
                  <div className="font-mono text-[10px] opacity-55 truncate mt-1.5 pt-1 border-t border-slate-800/60">
                    sha256:{b.hash.slice(0, 10)}…
                  </div>
                </div>
                {idx < chainBlocks.length - 1 && (
                  <ArrowRight className="w-4 h-4 text-indigo-400 shrink-0" />
                )}
              </React.Fragment>
            ))}
          </div>
        )}
      </div>

      {/* Unified Cryptographic Audit Trail Table */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Immutable Cryptographic Audit Trail ({wal?.recent?.length ?? 0} recent WAL records)
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Node-local fsynced WAL ({wal?.segment_count ?? 0} segment(s) · {((wal?.total_bytes ?? 0) / 1024).toFixed(1)} KB)
            </p>
          </div>
        </div>

        <div className="space-y-2 max-h-[420px] overflow-y-auto pr-1">
          {(wal?.recent || []).map((r) => (
            <div
              key={r.lsn}
              className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs"
            >
              <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                <span className="font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                  #{r.lsn}
                </span>
                <span className="font-mono font-semibold text-white">{r.op}</span>
                <span className="font-mono text-slate-400 truncate max-w-[260px]">{r.resource}</span>
                <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 font-mono text-[10px] flex items-center gap-1">
                  <User className="w-2.5 h-2.5" /> {r.actor || 'system'}
                </span>
              </div>
              <div className="flex items-center gap-3 font-mono text-[11px] text-slate-500 shrink-0">
                <span>{r.timestamp ? new Date(r.timestamp).toLocaleTimeString() : ''}</span>
                <span>{r.hash}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Only render supplemental DB Audit Logs if present (prevents confusing empty "Audit Logs (0)") */}
      {audits.length > 0 && (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-2">
          <h3 className="text-sm font-semibold text-white">Cluster-Wide DB Audit Events ({audits.length})</h3>
          <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
            {audits.slice(0, 30).map((a, idx) => (
              <div
                key={a.id ?? idx}
                className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs"
              >
                <div>
                  <span className="font-medium text-indigo-300">{a.action}</span>
                  <span className="text-slate-400 ml-2">by {a.username}</span>
                </div>
                <span className="text-slate-500 font-mono">
                  {a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : ''}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
