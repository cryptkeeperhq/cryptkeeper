import React, { useEffect, useState } from 'react';
import { HardDrive, ShieldCheck, AlertTriangle, RefreshCw } from 'lucide-react';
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Encrypted Write-Ahead Log &amp; Audit</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            CRC32-checksummed, AES-256-GCM encrypted, SHA-256 hash-chained durability log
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

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="text-xs text-slate-400 flex items-center justify-between">
            <span>CURRENT LSN</span>
            <HardDrive className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-semibold text-white">{wal?.current_lsn ?? 0}</div>
          <div className="text-xs text-slate-500 mt-1 font-mono">{wal?.dir || './data/wal'}</div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="text-xs text-slate-400">SEGMENTS / SIZE</div>
          <div className="mt-2 text-2xl font-semibold text-white">
            {wal?.segment_count ?? 0}{' '}
            <span className="text-xs font-normal text-slate-400">
              ({((wal?.total_bytes ?? 0) / 1024).toFixed(1)} KB)
            </span>
          </div>
          <div className="text-xs text-slate-500 mt-1">fsync on every commit</div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="text-xs text-slate-400">SHA-256 HASH CHAIN TIP</div>
          <div className="mt-2 font-mono text-xs text-emerald-300 break-all">
            {wal?.last_hash || 'Empty log'}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Recent WAL Records</h3>
          <div className="space-y-2 max-h-96 overflow-y-auto">
            {(wal?.recent || []).map((r) => (
              <div
                key={r.lsn}
                className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono text-emerald-400">#{r.lsn}</span>
                  <span className="font-medium text-white">{r.op}</span>
                  <span className="font-mono text-slate-400 truncate">{r.resource}</span>
                </div>
                <span className="font-mono text-slate-500 shrink-0 ml-2">{r.hash}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Audit Logs ({audits.length})</h3>
          <div className="space-y-2 max-h-96 overflow-y-auto">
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
      </div>
    </div>
  );
};
