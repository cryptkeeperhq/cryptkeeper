import React, { useEffect, useState } from 'react';
import {
  Webhook,
  Database,
  Radio,
  Download,
  Plus,
  Trash2,
  Send,
  CheckCircle2,
  AlertCircle,
  Copy,
  RefreshCw,
} from 'lucide-react';
import { api, getToken } from '../api';

interface CMDBAsset {
  asset_id: string;
  asset_type: string;
  name: string;
  algorithm?: string;
  is_pqc: boolean;
  state: string;
  backend?: string;
  owner?: string;
  tags?: Record<string, string>;
  days_until_expiry?: number;
}

interface WebhookSub {
  id: string;
  name: string;
  url: string;
  events: string[];
  enabled: boolean;
  created_by: string;
  created_at: string;
  last_sent_at?: string;
  last_status?: number;
}

interface WebhookDelivery {
  id: string;
  subscription_name: string;
  event: string;
  resource: string;
  status_code: number;
  success: boolean;
  error?: string;
  duration_ms: number;
  created_at: string;
}

interface SIEMConfig {
  enabled: boolean;
  format: string;
  endpoint_url: string;
  auth_header?: string;
}

export const IntegrationsPage: React.FC = () => {
  const [subTab, setSubTab] = useState<'cmdb' | 'webhooks' | 'siem'>('cmdb');
  const [assets, setAssets] = useState<CMDBAsset[]>([]);
  const [assetType, setAssetType] = useState('');
  const [tagFilter, setTagFilter] = useState('');
  const [subs, setSubs] = useState<WebhookSub[]>([]);
  const [supportedEvents, setSupportedEvents] = useState<string[]>([]);
  const [deliveries, setDeliveries] = useState<WebhookDelivery[]>([]);
  const [siemCfg, setSiemCfg] = useState<SIEMConfig>({ enabled: false, format: 'ocsf', endpoint_url: '', auth_header: '' });

  const [showNewWh, setShowNewWh] = useState(false);
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whEvents, setWhEvents] = useState<string[]>(['key.created', 'key.rotated', 'cert.issued', 'cert.revoked']);
  const [createdSecret, setCreatedSecret] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const loadCMDB = async () => {
    const qs = new URLSearchParams();
    if (assetType) qs.set('type', assetType);
    if (tagFilter.trim()) qs.set('tag', tagFilter.trim());
    const res = await api.get<{ assets: CMDBAsset[] }>(`/inventory/v1/assets?${qs.toString()}`).catch(() => ({ assets: [] }));
    setAssets(res.assets || []);
  };

  const loadWebhooks = async () => {
    const [wh, deliv] = await Promise.all([
      api.get<{ subscriptions: WebhookSub[]; supported_events: string[] }>('/webhooks').catch(() => ({ subscriptions: [], supported_events: [] })),
      api.get<WebhookDelivery[]>('/webhooks/deliveries').catch(() => []),
    ]);
    setSubs(wh.subscriptions || []);
    setSupportedEvents(wh.supported_events || []);
    setDeliveries(Array.isArray(deliv) ? deliv : []);
  };

  const loadSIEM = async () => {
    const cfg = await api.get<SIEMConfig>('/siem/config').catch(() => ({ enabled: false, format: 'ocsf', endpoint_url: '' }));
    setSiemCfg(cfg);
  };

  useEffect(() => {
    loadCMDB();
    loadWebhooks();
    loadSIEM();
  }, []);

  useEffect(() => {
    loadCMDB();
  }, [assetType]);

  const downloadEndpoint = async (path: string, filename: string) => {
    setError('');
    try {
      const resp = await fetch(`/api${path}`, {
        headers: { Authorization: `Bearer ${getToken()}` },
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      setNotice(`Downloaded ${filename}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed');
    }
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const res = await api.post<{ subscription: WebhookSub; signing_key: string }>('/webhooks', {
        name: whName,
        url: whUrl,
        events: whEvents.length > 0 ? whEvents : ['*'],
      });
      setCreatedSecret(res.signing_key);
      setWhName('');
      setWhUrl('');
      setShowNewWh(false);
      setNotice(`Created signed webhook "${res.subscription.name}". Save the HMAC signing secret shown below.`);
      await loadWebhooks();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create webhook');
    }
  };

  const handleTestWebhook = async (id: string) => {
    setError('');
    try {
      const rec = await api.post<WebhookDelivery>(`/webhooks/${id}/test`);
      setNotice(rec.success ? `Test event delivered (HTTP ${rec.status_code} in ${rec.duration_ms}ms)` : `Test delivery failed: ${rec.error}`);
      await loadWebhooks();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Test delivery failed');
    }
  };

  const handleDeleteWebhook = async (id: string) => {
    if (!window.confirm('Delete this webhook subscription?')) return;
    setError('');
    try {
      await api.del(`/webhooks/${id}`);
      setNotice('Webhook subscription deleted');
      await loadWebhooks();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const handleSaveSIEM = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const saved = await api.put<SIEMConfig>('/siem/config', siemCfg);
      setSiemCfg(saved);
      setNotice(`SIEM streaming configuration saved (${saved.format.toUpperCase()}, ${saved.enabled ? 'Enabled' : 'Disabled'})`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save SIEM config');
    }
  };

  const toggleEvent = (ev: string) => {
    setWhEvents((prev) => (prev.includes(ev) ? prev.filter((x) => x !== ev) : [...prev, ev]));
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">Enterprise Integrations &amp; Compliance</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            CMDB asset inventory API, CycloneDX 1.6 CBOM, HMAC-SHA256 workflow webhooks, and OCSF / CEF SIEM streaming
          </p>
        </div>
        <div className="flex gap-1 bg-slate-900 p-1 rounded-xl border border-slate-800 text-xs">
          <button
            onClick={() => setSubTab('cmdb')}
            className={`px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition ${
              subTab === 'cmdb' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            <Database className="w-3.5 h-3.5" /> CMDB &amp; CBOM
          </button>
          <button
            onClick={() => setSubTab('webhooks')}
            className={`px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition ${
              subTab === 'webhooks' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            <Webhook className="w-3.5 h-3.5" /> Event Webhooks ({subs.length})
          </button>
          <button
            onClick={() => setSubTab('siem')}
            className={`px-3 py-1.5 rounded-lg font-medium flex items-center gap-1.5 transition ${
              subTab === 'siem' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            <Radio className="w-3.5 h-3.5" /> SIEM (OCSF / CEF)
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-400 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" /> {error}
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-400 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" /> {notice}
        </div>
      )}

      {/* TAB 1: CMDB ASSET INVENTORY & CYCLONEDX CBOM */}
      {subTab === 'cmdb' && (
        <div className="space-y-4">
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <select
                value={assetType}
                onChange={(e) => setAssetType(e.target.value)}
                className="px-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
              >
                <option value="">All Asset Types</option>
                <option value="key">KMS Keys</option>
                <option value="certificate">Issued Certificates</option>
                <option value="ca">Intermediate CAs</option>
                <option value="namespace">Secret Namespaces</option>
              </select>
              <input
                value={tagFilter}
                onChange={(e) => setTagFilter(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && loadCMDB()}
                placeholder="Filter by tag (e.g. owner=secops or app=payments)"
                className="w-72 px-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
              />
              <button
                onClick={loadCMDB}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white flex items-center gap-1"
              >
                <RefreshCw className="w-3.5 h-3.5" /> Apply
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => downloadEndpoint('/inventory/v1/assets?format=csv', 'cryptkeeper-cmdb-inventory.csv')}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" /> Export CMDB CSV
              </button>
              <button
                onClick={() => downloadEndpoint('/inventory/v1/cbom', 'cryptkeeper-cbom-cyclonedx-1.6.json')}
                className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" /> CycloneDX 1.6 CBOM
              </button>
            </div>
          </div>

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800/90 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4">Type</th>
                    <th className="py-3 px-4">Asset Name</th>
                    <th className="py-3 px-4">Algorithm</th>
                    <th className="py-3 px-4">State</th>
                    <th className="py-3 px-4">Owner</th>
                    <th className="py-3 px-4">Metadata Tags</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {assets.map((a) => (
                    <tr key={`${a.asset_type}-${a.asset_id}`} className="hover:bg-slate-800/40 transition">
                      <td className="py-2.5 px-4 uppercase text-[10px] font-semibold text-indigo-400">{a.asset_type}</td>
                      <td className="py-2.5 px-4 font-medium text-white">{a.name}</td>
                      <td className="py-2.5 px-4 text-slate-300">
                        {a.algorithm || '—'}
                        {a.is_pqc && (
                          <span className="ml-1.5 px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-400 border border-indigo-500/25 text-[10px] font-semibold">
                            PQC
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-slate-300">{a.state}</td>
                      <td className="py-2.5 px-4 text-slate-400">{a.owner || '—'}</td>
                      <td className="py-2.5 px-4">
                        <div className="flex flex-wrap gap-1">
                          {Object.entries(a.tags || {}).length === 0 ? (
                            <span className="text-slate-500">—</span>
                          ) : (
                            Object.entries(a.tags || {}).map(([k, v]) => (
                              <span key={k} className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">
                                {k}={v}
                              </span>
                            ))
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 text-xs text-slate-400 space-y-1.5">
            <div className="font-semibold text-white">Programmatic CMDB Pull Endpoints</div>
            <div><code>GET /api/inventory/v1/assets?type=key&amp;tag=env:prod&amp;format=json|csv</code></div>
            <div><code>GET /api/inventory/v1/cbom</code> — CycloneDX 1.6 Cryptographic Bill of Materials</div>
          </div>
        </div>
      )}

      {/* TAB 2: SIGNED EVENT WEBHOOKS */}
      {subTab === 'webhooks' && (
        <div className="space-y-4">
          <div className="flex justify-end">
            <button
              onClick={() => setShowNewWh((v) => !v)}
              className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center gap-1.5"
            >
              <Plus className="w-4 h-4" /> Add Webhook Subscription
            </button>
          </div>

          {createdSecret && (
            <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-1.5 text-xs">
              <div className="font-semibold text-amber-400">Save your HMAC-SHA256 Signing Secret (shown once):</div>
              <div className="flex items-center gap-2">
                <code className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-white">{createdSecret}</code>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(createdSecret);
                    setNotice('Copied webhook signing secret');
                  }}
                  className="px-2.5 py-1 rounded bg-slate-800 text-white flex items-center gap-1"
                >
                  <Copy className="w-3 h-3" /> Copy
                </button>
              </div>
              <div className="text-slate-400">Verify incoming webhooks using the <code>X-CryptKeeper-Signature: sha256=&lt;hmac&gt;</code> header.</div>
            </div>
          )}

          {showNewWh && (
            <form onSubmit={handleCreateWebhook} className="bg-slate-900/70 border border-indigo-500/30 rounded-xl p-5 space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <input
                  required
                  value={whName}
                  onChange={(e) => setWhName(e.target.value)}
                  placeholder="Subscription Name (e.g. servicenow-cmdb-sync)"
                  className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
                />
                <input
                  required
                  type="url"
                  value={whUrl}
                  onChange={(e) => setWhUrl(e.target.value)}
                  placeholder="https://hooks.example.com/cryptkeeper"
                  className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
                />
              </div>
              <div>
                <div className="text-xs text-slate-400 mb-2">Subscribed Events:</div>
                <div className="flex flex-wrap gap-1.5">
                  {supportedEvents.map((ev) => (
                    <button
                      type="button"
                      key={ev}
                      onClick={() => toggleEvent(ev)}
                      className={`px-2.5 py-1 rounded-lg border text-xs transition ${
                        whEvents.includes(ev)
                          ? 'bg-indigo-600 text-white border-indigo-500'
                          : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-white'
                      }`}
                    >
                      {ev}
                    </button>
                  ))}
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setShowNewWh(false)} className="px-3 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-300">
                  Cancel
                </button>
                <button type="submit" className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">
                  Create Subscription
                </button>
              </div>
            </form>
          )}

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
            {subs.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-400">
                No webhook subscriptions yet. Add one to trigger ServiceNow, Jira, Slack, or PagerDuty on key/cert lifecycle events.
              </div>
            ) : (
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800/90 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4">Name</th>
                    <th className="py-3 px-4">Endpoint URL</th>
                    <th className="py-3 px-4">Events</th>
                    <th className="py-3 px-4">Last Delivery</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {subs.map((s) => (
                    <tr key={s.id} className="hover:bg-slate-800/40">
                      <td className="py-3 px-4 font-medium text-white">{s.name}</td>
                      <td className="py-3 px-4 text-slate-400 truncate max-w-[260px]">{s.url}</td>
                      <td className="py-3 px-4">
                        <div className="flex flex-wrap gap-1">
                          {(s.events || []).map((ev) => (
                            <span key={ev} className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">
                              {ev}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-slate-400">
                        {s.last_status ? `HTTP ${s.last_status}` : 'Never sent'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => handleTestWebhook(s.id)}
                            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-white flex items-center gap-1"
                          >
                            <Send className="w-3 h-3" /> Test
                          </button>
                          <button
                            onClick={() => handleDeleteWebhook(s.id)}
                            className="p-1.5 rounded text-slate-400 hover:text-red-400 hover:bg-slate-800"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {deliveries.length > 0 && (
            <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 text-xs font-semibold text-white">
                Recent Webhook Deliveries ({deliveries.length})
              </div>
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800/80 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    <th className="py-2.5 px-4">Event</th>
                    <th className="py-2.5 px-4">Subscription</th>
                    <th className="py-2.5 px-4">Resource</th>
                    <th className="py-2.5 px-4">Status</th>
                    <th className="py-2.5 px-4 text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {deliveries.slice(0, 15).map((d) => (
                    <tr key={d.id}>
                      <td className="py-2 px-4 font-medium text-white">{d.event}</td>
                      <td className="py-2 px-4 text-slate-300">{d.subscription_name}</td>
                      <td className="py-2 px-4 text-slate-400 truncate max-w-[200px]">{d.resource}</td>
                      <td className="py-2 px-4">
                        <span className={d.success ? 'text-emerald-400' : 'text-red-400'}>
                          {d.success ? `HTTP ${d.status_code}` : d.error || 'Failed'}
                        </span>
                      </td>
                      <td className="py-2 px-4 text-right text-slate-400 tabular-nums">{d.duration_ms}ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: SIEM LOG STREAMING (OCSF 1.1 & CEF) */}
      {subTab === 'siem' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <form onSubmit={handleSaveSIEM} className="lg:col-span-7 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Real-Time SIEM HTTP Sink</h3>
            <p className="text-xs text-slate-400">
              Stream every cluster-wide WAL audit record in real time to Splunk HEC, Datadog, Microsoft Sentinel, AWS Security Lake, or Cribl.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Standard Log Format</label>
                <select
                  value={siemCfg.format}
                  onChange={(e) => setSiemCfg({ ...siemCfg, format: e.target.value })}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
                >
                  <option value="ocsf">OCSF 1.1 JSON (Splunk / Sentinel / Security Lake)</option>
                  <option value="cef">CEF:0 Common Event Format (QRadar / ArcSight)</option>
                  <option value="json">Raw Structured JSON</option>
                </select>
              </div>
              <div className="flex items-end">
                <label className="flex items-center gap-2 text-xs text-slate-300 pb-2">
                  <input
                    type="checkbox"
                    checked={siemCfg.enabled}
                    onChange={(e) => setSiemCfg({ ...siemCfg, enabled: e.target.checked })}
                  />
                  Enable Real-Time Audit Streaming
                </label>
              </div>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">SIEM Collector / HEC Endpoint URL</label>
              <input
                type="url"
                value={siemCfg.endpoint_url}
                onChange={(e) => setSiemCfg({ ...siemCfg, endpoint_url: e.target.value })}
                placeholder="https://splunk.corp.local:8088/services/collector/event"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Authorization Header (Optional)</label>
              <input
                type="password"
                value={siemCfg.auth_header || ''}
                onChange={(e) => setSiemCfg({ ...siemCfg, auth_header: e.target.value })}
                placeholder="Splunk <hec-token> or Bearer <api-key>"
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
              />
            </div>
            <div className="flex justify-end">
              <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">
                Save SIEM Configuration
              </button>
            </div>
          </form>

          <div className="lg:col-span-5 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">On-Demand Standardized Audit Exports</h3>
            <p className="text-xs text-slate-400">
              Download the current cluster-wide encrypted WAL audit ledger in standard SIEM formats for offline review or compliance evidence.
            </p>
            <div className="space-y-2.5">
              <button
                onClick={() => downloadEndpoint('/wal/export?format=ocsf', 'cryptkeeper-audit.ocsf.ndjson')}
                className="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-800 hover:border-indigo-500/40 text-left flex items-center justify-between text-xs transition"
              >
                <div>
                  <div className="font-semibold text-white">OCSF 1.1 NDJSON</div>
                  <div className="text-slate-400 text-[11px]">class_uid 6003 (API Activity)</div>
                </div>
                <Download className="w-4 h-4 text-indigo-400" />
              </button>
              <button
                onClick={() => downloadEndpoint('/wal/export?format=cef', 'cryptkeeper-audit.cef.log')}
                className="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-800 hover:border-indigo-500/40 text-left flex items-center justify-between text-xs transition"
              >
                <div>
                  <div className="font-semibold text-white">CEF:0 Common Event Format</div>
                  <div className="text-slate-400 text-[11px]">ArcSight / QRadar / Syslog compatible</div>
                </div>
                <Download className="w-4 h-4 text-indigo-400" />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
