import React, { useEffect, useMemo, useState } from 'react';
import {
  HardDrive,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  User,
  Search,
  Copy,
  Check,
  Download,
  Lock,
  ChevronRight,
} from 'lucide-react';
import { api, getToken } from '../api';
import { copyToClipboard } from '../utils/clipboard';
import { AuditLogItem, WALStatus, WALVerifyResult } from '../types';
import { TablePagination } from '../components/TablePagination';
import { SlideOverDrawer } from '../components/SlideOverDrawer';

type WALRecord = NonNullable<WALStatus['recent']>[number];

export const WalAuditPage: React.FC = () => {
  const [wal, setWal] = useState<WALStatus | null>(null);
  const [verify, setVerify] = useState<WALVerifyResult | null>(null);
  const [audits, setAudits] = useState<AuditLogItem[]>([]);
  const [verifying, setVerifying] = useState(false);

  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [selected, setSelected] = useState<WALRecord | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  const load = async () => {
    const [w, a] = await Promise.all([
      api.get<WALStatus>('/wal/status').catch(() => null),
      api.get<AuditLogItem[] | { logs?: AuditLogItem[] }>('/audit-logs').catch(() => []),
    ]);
    setWal(w);
    const list = Array.isArray(a) ? a : Array.isArray(a?.logs) ? a.logs : [];
    setAudits(list);
  };

  useEffect(() => {
    load();
  }, []);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await api.post<WALVerifyResult>('/wal/verify');
      setVerify(res);
    } catch (err) {
      setVerify({
        valid: false,
        records_checked: 0,
        segments: 0,
        last_lsn: 0,
        last_hash: '',
        error: err instanceof Error ? err.message : 'WAL verification request failed',
        verified_at: new Date().toISOString(),
      });
    } finally {
      setVerifying(false);
    }
  };

  const records = wal?.recent || [];

  const filteredRecords = useMemo(() => {
    const q = search.trim().toLowerCase();
    return records.filter((r) => {
      if (categoryFilter !== 'all') {
        const op = r.op.toUpperCase();
        if (categoryFilter === 'kms' && !op.startsWith('KEY_') && !op.startsWith('KMS_')) return false;
        if (categoryFilter === 'pki' && !op.startsWith('PKI_') && !op.startsWith('CERT_') && !op.startsWith('ACME_')) return false;
        if (categoryFilter === 'secrets' && !op.startsWith('SECRET_') && !op.startsWith('PATH_')) return false;
        if (categoryFilter === 'transform' && !op.startsWith('TRANSFORM_')) return false;
        if (categoryFilter === 'rbac' && !op.startsWith('RBAC_') && !op.startsWith('QUORUM_') && !op.startsWith('OIDC_')) return false;
      }
      if (!q) return true;
      return (
        String(r.lsn).includes(q) ||
        r.op.toLowerCase().includes(q) ||
        (r.resource || '').toLowerCase().includes(q) ||
        (r.actor || 'system').toLowerCase().includes(q) ||
        (r.hash || '').toLowerCase().includes(q)
      );
    });
  }, [records, search, categoryFilter]);

  const pagedRecords = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filteredRecords.slice(start, start + pageSize);
  }, [filteredRecords, page, pageSize]);

  const opTone = (op: string) => {
    if (op.includes('DESTROY') || op.includes('REVOKE') || op.includes('DELETE')) {
      return { dot: 'bg-red-400', badge: 'bg-red-500/10 text-red-400 border-red-500/25' };
    }
    if (op.includes('ROTATE') || op.includes('QUORUM') || op.includes('STATE')) {
      return { dot: 'bg-amber-400', badge: 'bg-amber-500/10 text-amber-400 border-amber-500/25' };
    }
    if (op.includes('CREATE') || op.includes('ISSUE')) {
      return { dot: 'bg-emerald-400', badge: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25' };
    }
    return { dot: 'bg-indigo-400', badge: 'bg-indigo-500/10 text-indigo-300 border-indigo-500/25' };
  };

  const handleExportSIEM = async (format: 'ocsf' | 'cef') => {
    try {
      const resp = await fetch(`/api/wal/export?format=${format}`, {
        headers: { Authorization: `Bearer ${getToken()}` },
      });
      if (!resp.ok) return;
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = format === 'cef' ? 'cryptkeeper-audit.cef.log' : 'cryptkeeper-audit.ocsf.ndjson';
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      // ignore
    }
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(filteredRecords, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cryptkeeper-wal-lsn-${wal?.current_lsn ?? 0}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyHash = (h: string) => {
    void copyToClipboard(h);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 1500);
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Encrypted WAL &amp; Audit Ledger</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Tamper-evident audit log — every mutation is CRC32-checksummed, AES-256-GCM encrypted, and SHA-256 hash-chained on disk
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => handleExportSIEM('ocsf')}
            disabled={filteredRecords.length === 0}
            className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 flex items-center gap-1.5 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" /> OCSF
          </button>
          <button
            onClick={() => handleExportSIEM('cef')}
            disabled={filteredRecords.length === 0}
            className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 flex items-center gap-1.5 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" /> CEF
          </button>
          <button
            onClick={handleExportJson}
            disabled={filteredRecords.length === 0}
            className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 flex items-center gap-1.5 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" /> JSON
          </button>
          <button
            onClick={load}
            className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          <button
            onClick={handleVerify}
            disabled={verifying}
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white flex items-center gap-2"
          >
            <ShieldCheck className="w-4 h-4" />
            {verifying ? 'Verifying...' : 'Verify Integrity'}
          </button>
        </div>
      </div>

      {/* Verification Banner (shown after clicking Verify Integrity) */}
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
          <div className="min-w-0">
            <div className="font-semibold">
              {verify.valid
                ? `Cryptographic Verification Passed — ${verify.records_checked} record(s) verified across ${verify.segments} segment(s)`
                : `Integrity Failure Detected: ${verify.error}`}
            </div>
            {verify.last_hash && (
              <div className="text-xs opacity-80 mt-1 break-all">
                Chain Head (LSN #{verify.last_lsn}): <code>{verify.last_hash}</code>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Compact Integrity Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Chain Head</div>
          <div className="text-lg font-semibold text-white mt-1">LSN #{wal?.current_lsn ?? 0}</div>
          <div className="text-xs text-slate-500 mt-0.5">Monotonic sequence</div>
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Storage</div>
          <div className="text-lg font-semibold text-white mt-1">
            {((wal?.total_bytes ?? 0) / 1024).toFixed(1)} KB
          </div>
          <div className="text-xs text-slate-500 mt-0.5">
            Cluster-wide · {wal?.segment_count ?? 0} ledger(s)
          </div>
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Protection</div>
          <div className="text-lg font-semibold text-white mt-1 flex items-center gap-1.5">
            <Lock className="w-4 h-4 text-emerald-400" /> AES-256-GCM
          </div>
          <div className="text-xs text-slate-500 mt-0.5">CRC32 + SHA-256 linked</div>
        </div>
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Chain Status</div>
          <div className="text-lg font-semibold mt-1 flex items-center gap-1.5">
            {verify ? (
              verify.valid ? (
                <span className="text-emerald-400">Verified</span>
              ) : (
                <span className="text-red-400">Tamper Alert</span>
              )
            ) : (
              <span className="text-white">Active</span>
            )}
          </div>
          <div className="text-xs text-slate-500 mt-0.5">
            {records.length} recent record(s) loaded
          </div>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search by LSN, action, resource, actor, or SHA-256 hash..."
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white focus:outline-none focus:border-indigo-500"
          />
        </div>
        <select
          value={categoryFilter}
          onChange={(e) => {
            setCategoryFilter(e.target.value);
            setPage(1);
          }}
          className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
        >
          <option value="all">All Subsystems</option>
          <option value="kms">KMS &amp; Keys</option>
          <option value="pki">PKI &amp; Certificates</option>
          <option value="secrets">Secrets Vault</option>
          <option value="transform">Transform (FPE)</option>
          <option value="rbac">Access, RBAC &amp; Quorum</option>
        </select>
      </div>

      {/* Full-Width Paginated Audit Ledger Table */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-2xl overflow-hidden">
        {filteredRecords.length === 0 ? (
          <div className="p-12 text-center text-sm text-slate-400">
            <HardDrive className="w-8 h-8 text-slate-600 mx-auto mb-2" />
            No WAL audit records match the current filter.
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800/90 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4 w-20">LSN</th>
                    <th className="py-3 px-4">Action</th>
                    <th className="py-3 px-4">Resource</th>
                    <th className="py-3 px-4">Actor</th>
                    <th className="py-3 px-4">Timestamp</th>
                    <th className="py-3 px-4">Chain Hash</th>
                    <th className="py-3 px-4 w-10"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {pagedRecords.map((r) => {
                    const tone = opTone(r.op);
                    return (
                      <tr
                        key={r.lsn}
                        onClick={() => setSelected(r)}
                        className={`cursor-pointer transition ${
                          selected?.lsn === r.lsn ? 'bg-indigo-500/10' : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-3 px-4 font-medium text-slate-300 tabular-nums">#{r.lsn}</td>
                        <td className="py-3 px-4">
                          <span
                            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full border text-[11px] font-medium ${tone.badge}`}
                          >
                            <span className={`w-1.5 h-1.5 rounded-full ${tone.dot}`} />
                            {r.op}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-white font-medium max-w-[300px] truncate">
                          {r.resource || '—'}
                        </td>
                        <td className="py-3 px-4">
                          <span className="inline-flex items-center gap-1 text-slate-300">
                            <User className="w-3 h-3 text-slate-400" />
                            {r.actor || 'system'}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-slate-400 whitespace-nowrap tabular-nums">
                          {r.timestamp ? new Date(r.timestamp).toLocaleString() : '—'}
                        </td>
                        <td className="py-3 px-4 text-slate-400 tabular-nums">
                          {r.hash ? `${r.hash.slice(0, 14)}…` : '—'}
                        </td>
                        <td className="py-3 px-4 text-right text-slate-400">
                          <ChevronRight className="w-4 h-4 inline" />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={page}
              pageSize={pageSize}
              total={filteredRecords.length}
              onPageChange={setPage}
              onPageSizeChange={(sz) => {
                setPageSize(sz);
                setPage(1);
              }}
            />
          </>
        )}
      </div>

      {/* Supplemental DB Audit Events (only shown if present) */}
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
                <span className="text-slate-500">
                  {a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : ''}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Slide-Over Cryptographic Record Inspector */}
      <SlideOverDrawer
        open={!!selected}
        onClose={() => setSelected(null)}
        title={selected ? `WAL Record #${selected.lsn}` : ''}
        subtitle={selected ? `${selected.op} · ${selected.resource || 'system'}` : ''}
        headerExtra={
          selected && (
            <span className={`px-2 py-0.5 rounded-full border text-[11px] font-medium ${opTone(selected.op).badge}`}>
              {selected.op}
            </span>
          )
        }
      >
        {selected && (
          <div className="space-y-5">
            <div className="grid grid-cols-2 gap-3">
              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                <div className="text-[11px] text-slate-400">Actor</div>
                <div className="text-sm font-medium text-white mt-1 flex items-center gap-1.5">
                  <User className="w-3.5 h-3.5 text-indigo-400" /> {selected.actor || 'system'}
                </div>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800">
                <div className="text-[11px] text-slate-400">Timestamp</div>
                <div className="text-sm font-medium text-white mt-1 tabular-nums">
                  {selected.timestamp ? new Date(selected.timestamp).toLocaleString() : '—'}
                </div>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Cryptographic Proof
                </span>
                <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/25 text-[11px] font-medium">
                  AES-256-GCM · SHA-256
                </span>
              </div>
              <div>
                <div className="text-[11px] text-slate-400">Resource Target</div>
                <div className="text-sm text-white font-medium mt-0.5 break-all">{selected.resource || '—'}</div>
              </div>
              <div>
                <div className="flex items-center justify-between">
                  <span className="text-[11px] text-slate-400">Record SHA-256 Hash</span>
                  <button
                    onClick={() => copyHash(selected.hash)}
                    className="text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
                  >
                    {copiedHash ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedHash ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="mt-1 p-2.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300 break-all whitespace-pre-wrap">
                  {selected.hash}
                </pre>
              </div>
              <div className="text-xs text-slate-400 pt-1">
                Linked sequentially to LSN #{Math.max(0, selected.lsn - 1)}. Modifying or deleting any prior record invalidates this digest and triggers an alert on Verify Integrity.
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                SIEM / Compliance JSON
              </div>
              <pre className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-xs text-slate-300 overflow-x-auto">
                {JSON.stringify(selected, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
};
