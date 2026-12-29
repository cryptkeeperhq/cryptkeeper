import React, { useEffect, useState } from 'react';
import { Network, RefreshCw, Shield, Activity } from 'lucide-react';
import { api } from '../api';
import { KMIPStatus, ManagedKey } from '../types';

export const KmipPage: React.FC = () => {
  const [status, setStatus] = useState<KMIPStatus | null>(null);
  const [keys, setKeys] = useState<ManagedKey[]>([]);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [st, k] = await Promise.all([
        api.get<KMIPStatus>('/kmip/status').catch(() => null),
        api.get<ManagedKey[]>('/kms/keys').catch(() => []),
      ]);
      setStatus(st);
      setKeys(Array.isArray(k) ? k : []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-semibold text-white">OASIS KMIP Server</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Native KMIP 1.4 / 2.1 TTLV binary protocol over TLS/mTLS backed by CryptKeeper KMaaS
          </p>
        </div>
        <button
          onClick={load}
          className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 flex items-center gap-2"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="text-xs text-slate-400 flex items-center justify-between">
            <span>LISTENER ENDPOINT</span>
            <Network className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-lg font-semibold text-white">
            {status?.address || 'localhost:5696'}
          </div>
          <div className="mt-1 text-xs text-emerald-400">
            {status?.listening ? '● Listening (TLS/mTLS)' : '○ Stopped'}
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="text-xs text-slate-400 flex items-center justify-between">
            <span>PROTOCOL</span>
            <Shield className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="mt-2 text-sm font-semibold text-white">
            {status?.protocol || 'OASIS KMIP 1.4 / 2.1'}
          </div>
          <div className="mt-1 text-xs text-slate-400">Classical KMIP + CryptKeeper PQC Vendor Extensions</div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <div className="text-xs text-slate-400 flex items-center justify-between">
            <span>TRAFFIC</span>
            <Activity className="w-4 h-4 text-purple-400" />
          </div>
          <div className="mt-2 text-2xl font-semibold text-white">
            {status?.total_operations ?? 0} <span className="text-xs font-normal text-slate-400">ops</span>
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {status?.active_sessions ?? 0} active client sessions
          </div>
        </div>
      </div>

      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Supported KMIP Operations</h3>
        <div className="flex flex-wrap gap-2">
          {(status?.supported_operations || []).map((op) => (
            <span
              key={op}
              className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-300"
            >
              {op}
            </span>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Recent KMIP Operations</h3>
          {!status?.recent_operations?.length ? (
            <p className="text-sm text-slate-500 py-8 text-center">
              No KMIP client calls received yet. Connect a KMIP 1.4/2.1 client to{' '}
              <code className="text-cyan-400">{status?.address || 'localhost:5696'}</code>.
            </p>
          ) : (
            <div className="space-y-2 max-h-[calc(100vh-410px)] min-h-[320px] overflow-y-auto pr-1">
              {status.recent_operations.map((op, idx) => (
                <div
                  key={idx}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs"
                >
                  <div>
                    <span className="font-mono text-cyan-300 font-medium">{op.operation}</span>
                    <span className="text-slate-500 ml-2">{op.client}</span>
                  </div>
                  <span
                    className={
                      op.status === 'Success' ? 'text-emerald-400' : 'text-red-400'
                    }
                  >
                    {op.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-3">
            KMIP-Accessible Managed Objects ({keys.length})
          </h3>
          <p className="text-xs text-slate-400 mb-3">
            All keys in CryptKeeper KMaaS are immediately addressable via KMIP{' '}
            <code className="text-slate-300">Locate</code>, <code className="text-slate-300">Get</code>,{' '}
            <code className="text-slate-300">Encrypt</code>, and <code className="text-slate-300">Sign</code>.
          </p>
          <div className="space-y-2 max-h-[calc(100vh-410px)] min-h-[320px] overflow-y-auto pr-1">
            {keys.map((k) => (
              <div
                key={k.id}
                className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-medium text-white truncate">{k.name}</div>
                  <div className="font-mono text-[11px] text-slate-500 truncate">{k.id}</div>
                </div>
                <span className="font-mono text-slate-300 shrink-0 ml-2">{k.algorithm}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
