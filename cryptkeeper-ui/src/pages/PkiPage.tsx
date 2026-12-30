import React, { useEffect, useMemo, useState } from 'react';
import {
  Award,
  Plus,
  Upload,
  CheckCircle2,
  AlertCircle,
  Copy,
  FileCode2,
  ShieldAlert,
  Sparkles,
  FileCheck2,
  Search,
  Power,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import { IntermediateCA, IssuedBundle, IssuedCertificate, PKIProfile } from '../types';
import { TablePagination } from '../components/TablePagination';
import { SlideOverDrawer } from '../components/SlideOverDrawer';
import { TagEditor } from '../components/TagEditor';

export const PkiPage: React.FC = () => {
  const [intermediates, setIntermediates] = useState<IntermediateCA[]>([]);
  const [certs, setCerts] = useState<IssuedCertificate[]>([]);
  const [profiles, setProfiles] = useState<PKIProfile[]>([]);
  const [panel, setPanel] = useState<'none' | 'csr' | 'import' | 'issue'>('none');

  // Generate CSR form
  const [csrName, setCsrName] = useState('');
  const [csrCN, setCsrCN] = useState('');
  const [csrOrg, setCsrOrg] = useState('CryptKeeper');
  const [csrAlg, setCsrAlg] = useState('ECDSA-P256');

  // Activate Pending CSR form
  const [activatingId, setActivatingId] = useState<string | null>(null);
  const [signedCertPEM, setSignedCertPEM] = useState('');
  const [rootChainPEM, setRootChainPEM] = useState('');

  // Import Signed Intermediate form
  const [impName, setImpName] = useState('');
  const [impCert, setImpCert] = useState('');
  const [impKey, setImpKey] = useState('');
  const [impChain, setImpChain] = useState('');

  // Issue Leaf Certificate form
  const [issueSubId, setIssueSubId] = useState('');
  const [issueProfile, setIssueProfile] = useState('kmip-client');
  const [issueCN, setIssueCN] = useState('');
  const [issueOrg, setIssueOrg] = useState('');
  const [issueDNS, setIssueDNS] = useState('');
  const [issueTTL, setIssueTTL] = useState(365);
  const [issueAlg, setIssueAlg] = useState('ECDSA-P256');
  const [issueCSR, setIssueCSR] = useState('');
  const [issuedBundle, setIssuedBundle] = useState<IssuedBundle | null>(null);

  // CRL / Chain modal output
  const [pemOutput, setPemOutput] = useState<{ title: string; content: string } | null>(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [certSearch, setCertSearch] = useState('');
  const [certStatusFilter, setCertStatusFilter] = useState<'all' | 'valid' | 'revoked'>('all');
  const [certPage, setCertPage] = useState(1);
  const [certPageSize, setCertPageSize] = useState(25);
  const [selectedCert, setSelectedCert] = useState<IssuedCertificate | null>(null);
  const [pqcVerifyMsg, setPqcVerifyMsg] = useState('');

  const filteredCerts = useMemo(() => {
    const q = certSearch.trim().toLowerCase();
    return certs.filter((c) => {
      if (certStatusFilter === 'valid' && c.revoked) return false;
      if (certStatusFilter === 'revoked' && !c.revoked) return false;
      if (q) {
        const hay = `${c.common_name} ${c.profile} ${c.algorithm} ${c.intermediate_name} ${c.serial_number}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [certs, certSearch, certStatusFilter]);

  const pagedCerts = useMemo(() => {
    const start = (certPage - 1) * certPageSize;
    return filteredCerts.slice(start, start + certPageSize);
  }, [filteredCerts, certPage, certPageSize]);

  const load = async () => {
    const [cas, cs, profs] = await Promise.all([
      api.get<IntermediateCA[]>('/pki/v2/intermediates').catch(() => []),
      api.get<IssuedCertificate[]>('/pki/v2/certificates').catch(() => []),
      api.get<PKIProfile[]>('/pki/v2/profiles').catch(() => []),
    ]);
    const caList = Array.isArray(cas) ? cas : [];
    setIntermediates(caList);
    setCerts(Array.isArray(cs) ? cs : []);
    setProfiles(Array.isArray(profs) ? profs : []);
    const activeCA = caList.find((c) => c.status === 'active');
    if (activeCA && !issueSubId) setIssueSubId(activeCA.id);
  };

  useEffect(() => {
    load();
  }, []);

  const copyText = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setNotice(`Copied ${label} to clipboard`);
  };

  const handleGenerateCSR = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const ca = await api.post<IntermediateCA>('/pki/v2/intermediates/csr', {
        name: csrName,
        common_name: csrCN,
        organization: csrOrg,
        algorithm: csrAlg,
      });
      setPanel('none');
      setCsrName('');
      setCsrCN('');
      setNotice(`Generated Intermediate CA CSR for "${ca.name}". Sign it with your external Root CA and click Activate.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CSR generation failed');
    }
  };

  const handleActivate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activatingId) return;
    setError('');
    try {
      await api.post(`/pki/v2/intermediates/${activatingId}/activate`, {
        certificate_pem: signedCertPEM,
        chain_pem: rootChainPEM,
      });
      setActivatingId(null);
      setSignedCertPEM('');
      setRootChainPEM('');
      setNotice('Intermediate CA verified against private key and activated!');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Activation failed');
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.post('/pki/v2/intermediates/import', {
        name: impName,
        certificate_pem: impCert,
        private_key_pem: impKey,
        chain_pem: impChain,
      });
      setPanel('none');
      setImpName('');
      setImpCert('');
      setImpKey('');
      setImpChain('');
      setNotice('Imported signed Intermediate CA (private key encrypted at rest)');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Import failed');
    }
  };

  const handleQuickDev = async () => {
    setError('');
    try {
      const ca = await api.post<IntermediateCA>('/pki/v2/intermediates/dev', {
        name: `issuing-subca-${Date.now().toString().slice(-4)}`,
        common_name: 'CryptKeeper Issuing Intermediate CA',
        organization: 'CryptKeeper',
      });
      setNotice(`Created dev Intermediate CA "${ca.name}" (signed by ephemeral external Root CA)`);
      setIssueSubId(ca.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create dev Sub-CA');
    }
  };

  const handleIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const dns = issueDNS
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const bundle = await api.post<IssuedBundle>('/pki/v2/certificates/issue', {
        intermediate_id: issueSubId,
        profile: issueProfile,
        common_name: issueCN,
        organization: issueOrg,
        dns_names: dns,
        ttl_days: Number(issueTTL),
        algorithm: issueAlg,
        csr_pem: issueCSR,
      });
      setIssuedBundle(bundle);
      setNotice(`Issued ${bundle.certificate.profile} certificate for "${bundle.certificate.common_name}"`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Certificate issuance failed');
    }
  };

  const handleRevoke = async (certId: string) => {
    setError('');
    try {
      await api.post(`/pki/v2/certificates/${certId}/revoke`, { reason: 'cessationOfOperation' });
      setNotice('Certificate revoked and added to Sub-CA CRL');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed');
    }
  };

  const handleViewCRL = async (ca: IntermediateCA) => {
    setError('');
    try {
      const pem = await api.get<string>(`/pki/v2/intermediates/${ca.id}/crl`);
      setPemOutput({ title: `Live Signed X.509 v2 CRL — ${ca.name}`, content: pem });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CRL generation failed');
    }
  };

  const handleViewChain = async (ca: IntermediateCA) => {
    setError('');
    try {
      const pem = await api.get<string>(`/pki/v2/intermediates/${ca.id}/chain`);
      setPemOutput({ title: `CA Certificate Chain — ${ca.name}`, content: pem });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load chain');
    }
  };

  const handleToggleIntermediateStatus = async (ca: IntermediateCA) => {
    const nextStatus = ca.status === 'active' ? 'disabled' : 'active';
    setError('');
    try {
      await api.put(`/pki/v2/intermediates/${ca.id}/status`, { status: nextStatus });
      setNotice(`Intermediate CA "${ca.name}" ${nextStatus === 'active' ? 're-enabled' : 'disabled'} — KMIP TLS trust synced across cluster`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update Sub-CA status');
    }
  };

  const handleDeleteIntermediate = async (ca: IntermediateCA) => {
    if (!window.confirm(`Permanently delete Intermediate CA "${ca.name}"? Certificates already issued by it will no longer be trusted for KMIP mTLS.`)) {
      return;
    }
    setError('');
    try {
      await api.del(`/pki/v2/intermediates/${ca.id}`);
      if (issueSubId === ca.id) setIssueSubId('');
      setNotice(`Deleted Intermediate CA "${ca.name}"`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete Sub-CA');
    }
  };

  const activeCAs = intermediates.filter((c) => c.status === 'active');

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">PKI &amp; Intermediate CAs</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Keep your Root CA offline externally — store signed Intermediate CAs in CryptKeeper to issue KMIP, mTLS, TLS &amp; Code Signing certificates
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => setPanel(panel === 'csr' ? 'none' : 'csr')}
            className="px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-1.5"
          >
            <FileCode2 className="w-4 h-4 text-indigo-400" /> Generate Sub-CA CSR
          </button>
          <button
            onClick={() => setPanel(panel === 'import' ? 'none' : 'import')}
            className="px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-medium text-slate-200 flex items-center gap-1.5"
          >
            <Upload className="w-4 h-4 text-cyan-400" /> Import Signed Sub-CA
          </button>
          <button
            onClick={handleQuickDev}
            className="px-3.5 py-2 rounded-xl bg-slate-900 border border-purple-500/30 hover:border-purple-500/60 text-xs font-medium text-purple-300 flex items-center gap-1.5"
          >
            <Sparkles className="w-4 h-4" /> Quick Dev Sub-CA
          </button>
          <button
            onClick={() => {
              setIssuedBundle(null);
              setPanel(panel === 'issue' ? 'none' : 'issue');
            }}
            disabled={activeCAs.length === 0}
            className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-xs font-medium text-white flex items-center gap-1.5"
          >
            <Plus className="w-4 h-4" /> Issue Certificate
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" /> {notice}
        </div>
      )}
      {error && (
        <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" /> {error}
        </div>
      )}

      {/* Generate CSR Form */}
      {panel === 'csr' && (
        <form
          onSubmit={handleGenerateCSR}
          className="bg-slate-900 border border-indigo-500/30 rounded-2xl p-5 grid grid-cols-1 md:grid-cols-4 gap-4"
        >
          <div className="md:col-span-4">
            <h3 className="text-sm font-semibold text-white">Generate Intermediate CA Key &amp; CSR (For External Root Signing)</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Private key never leaves CryptKeeper. Export the CSR, sign it with your offline Root CA, and upload the signed cert to activate.
            </p>
          </div>
          <input required placeholder="Sub-CA Name (e.g. prod-kmip-subca)" value={csrName} onChange={(e) => setCsrName(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
          <input required placeholder="Common Name (e.g. Acme Issuing CA)" value={csrCN} onChange={(e) => setCsrCN(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
          <input placeholder="Organization" value={csrOrg} onChange={(e) => setCsrOrg(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
          <select value={csrAlg} onChange={(e) => setCsrAlg(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
            <option value="ECDSA-P256">ECDSA-P256</option>
            <option value="ECDSA-P384">ECDSA-P384</option>
            <option value="RSA-4096">RSA-4096</option>
            <option value="Ed25519">Ed25519</option>
          </select>
          <div className="md:col-span-4 flex justify-end gap-2">
            <button type="button" onClick={() => setPanel('none')} className="px-3.5 py-2 rounded-lg bg-slate-800 text-xs text-slate-300">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">Generate CSR</button>
          </div>
        </form>
      )}

      {/* Import Signed Intermediate Form */}
      {panel === 'import' && (
        <form onSubmit={handleImport} className="bg-slate-900 border border-cyan-500/30 rounded-2xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">Import Externally Signed Intermediate CA</h3>
          <input required placeholder="Sub-CA Name" value={impName} onChange={(e) => setImpName(e.target.value)} className="w-full md:w-1/3 px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <textarea required rows={5} placeholder="Signed Intermediate Certificate PEM" value={impCert} onChange={(e) => setImpCert(e.target.value)} className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white" />
            <textarea required rows={5} placeholder="Intermediate Private Key PEM" value={impKey} onChange={(e) => setImpKey(e.target.value)} className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white" />
            <textarea rows={5} placeholder="External Root CA Chain PEM (optional)" value={impChain} onChange={(e) => setImpChain(e.target.value)} className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white" />
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setPanel('none')} className="px-3.5 py-2 rounded-lg bg-slate-800 text-xs text-slate-300">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white">Import Sub-CA</button>
          </div>
        </form>
      )}

      {/* Issue Certificate Form */}
      {panel === 'issue' && (
        <div className="bg-slate-900 border border-indigo-500/30 rounded-2xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">Issue X.509 Certificate from Intermediate CA</h3>
          <form onSubmit={handleIssue} className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
              {profiles.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => {
                    setIssueProfile(p.id);
                    setIssueTTL(p.default_ttl_days);
                  }}
                  className={`p-3 rounded-xl border text-left transition ${
                    issueProfile === p.id
                      ? 'bg-indigo-600/20 border-indigo-500 text-white'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <div className="text-xs font-semibold">{p.name}</div>
                  <div className="text-[10px] text-slate-400 mt-1">{p.ext_usages.join(', ')}</div>
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <select value={issueSubId} onChange={(e) => setIssueSubId(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white">
                {activeCAs.map((c) => (
                  <option key={c.id} value={c.id}>{c.name} ({c.common_name})</option>
                ))}
              </select>
              <input required={!issueCSR} placeholder="Common Name (e.g. vsan-kmip-01)" value={issueCN} onChange={(e) => setIssueCN(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" />
              <input placeholder="DNS SANs (comma-separated)" value={issueDNS} onChange={(e) => setIssueDNS(e.target.value)} className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm font-mono text-white" />
              <div className="flex gap-2">
                <input type="number" min={1} max={3650} value={issueTTL} onChange={(e) => setIssueTTL(Number(e.target.value))} className="w-24 px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-sm text-white" title="TTL Days" />
                <select value={issueAlg} onChange={(e) => setIssueAlg(e.target.value)} className="flex-1 px-2 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white">
                  <option value="ECDSA-P256+ML-DSA-65">ECDSA-P256 + ML-DSA-65 (PQC Hybrid)</option>
                  <option value="ECDSA-P256">ECDSA-P256</option>
                  <option value="ECDSA-P384">ECDSA-P384</option>
                  <option value="RSA-2048">RSA-2048</option>
                  <option value="Ed25519">Ed25519</option>
                </select>
              </div>
            </div>

            <textarea
              rows={2}
              placeholder="Optional: Paste client CSR PEM to sign externally generated keypair (leave blank to generate keypair here)"
              value={issueCSR}
              onChange={(e) => setIssueCSR(e.target.value)}
              className="w-full p-2.5 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-white"
            />

            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setPanel('none')} className="px-3.5 py-2 rounded-lg bg-slate-800 text-xs text-slate-300">Close</button>
              <button type="submit" className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white">Sign &amp; Issue Certificate</button>
            </div>
          </form>

          {issuedBundle && (
            <div className="pt-4 border-t border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="p-3 rounded-xl bg-slate-950 border border-emerald-500/30">
                <div className="flex justify-between items-center mb-1.5">
                  <span className="text-xs font-semibold text-emerald-300">Certificate PEM</span>
                  <button onClick={() => copyText(issuedBundle.certificate.certificate_pem, 'Certificate PEM')} className="text-xs text-indigo-400 flex items-center gap-1"><Copy className="w-3 h-3" /> Copy</button>
                </div>
                <pre className="text-[10px] font-mono text-slate-300 max-h-32 overflow-y-auto">{issuedBundle.certificate.certificate_pem}</pre>
              </div>
              {issuedBundle.private_key_pem && (
                <div className="p-3 rounded-xl bg-slate-950 border border-amber-500/30">
                  <div className="flex justify-between items-center mb-1.5">
                    <span className="text-xs font-semibold text-amber-300">Private Key (Save Now)</span>
                    <button onClick={() => copyText(issuedBundle.private_key_pem!, 'Private Key PEM')} className="text-xs text-indigo-400 flex items-center gap-1"><Copy className="w-3 h-3" /> Copy</button>
                  </div>
                  <pre className="text-[10px] font-mono text-slate-300 max-h-32 overflow-y-auto">{issuedBundle.private_key_pem}</pre>
                </div>
              )}
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <div className="flex justify-between items-center mb-1.5">
                  <span className="text-xs font-semibold text-slate-300">CA Chain PEM</span>
                  <button onClick={() => copyText(issuedBundle.ca_chain_pem, 'CA Chain PEM')} className="text-xs text-indigo-400 flex items-center gap-1"><Copy className="w-3 h-3" /> Copy</button>
                </div>
                <pre className="text-[10px] font-mono text-slate-300 max-h-32 overflow-y-auto">{issuedBundle.ca_chain_pem}</pre>
              </div>
            </div>
          )}
        </div>
      )}

      {/* PEM Viewer (CRL / Chain) */}
      {pemOutput && (
        <div className="bg-slate-900 border border-slate-700 rounded-xl p-4">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-white">{pemOutput.title}</span>
            <div className="flex gap-2">
              <button onClick={() => copyText(pemOutput.content, pemOutput.title)} className="text-xs text-indigo-400 flex items-center gap-1"><Copy className="w-3.5 h-3.5" /> Copy</button>
              <button onClick={() => setPemOutput(null)} className="text-xs text-slate-400 hover:text-white">Close</button>
            </div>
          </div>
          <pre className="text-[11px] font-mono text-emerald-300 bg-slate-950 p-3 rounded-lg max-h-48 overflow-y-auto">{pemOutput.content}</pre>
        </div>
      )}

      {/* Intermediate CAs Grid */}
      <div className="space-y-3">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          Stored Intermediate / Subordinate CAs ({intermediates.length})
        </h3>
        {intermediates.length === 0 ? (
          <div className="bg-slate-900/70 border border-slate-800 rounded-2xl p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-4 space-y-4 border-b lg:border-b-0 lg:border-r border-slate-800 pb-4 lg:pb-0 lg:pr-6">
              <div className="flex items-start gap-3">
                <span className="w-6 h-6 rounded-full bg-indigo-600 text-white text-xs font-semibold flex items-center justify-center shrink-0">1</span>
                <div>
                  <div className="text-sm font-semibold text-white">Select Workflow</div>
                  <p className="text-xs text-slate-400 mt-0.5">Choose how your Intermediate CA will be anchored to a Root CA.</p>
                </div>
              </div>
              <div className="flex items-start gap-3 opacity-60">
                <span className="w-6 h-6 rounded-full bg-slate-800 text-slate-300 text-xs font-semibold flex items-center justify-center shrink-0">2</span>
                <div>
                  <div className="text-sm font-medium text-slate-300">Activate Intermediate CA</div>
                  <p className="text-xs text-slate-500 mt-0.5">Sign CSR offline or spin up a quick dev authority.</p>
                </div>
              </div>
              <div className="flex items-start gap-3 opacity-60">
                <span className="w-6 h-6 rounded-full bg-slate-800 text-slate-300 text-xs font-semibold flex items-center justify-center shrink-0">3</span>
                <div>
                  <div className="text-sm font-medium text-slate-300">Issue PQC Hybrid &amp; KMIP Certs</div>
                  <p className="text-xs text-slate-500 mt-0.5">Issue mTLS, code-signing, or ACME v2 certificates.</p>
                </div>
              </div>
            </div>

            <div className="lg:col-span-8 space-y-4">
              <h3 className="text-base font-semibold text-white">Authority Quickstart</h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <button
                  onClick={() => setPanel('csr')}
                  className="p-5 rounded-xl bg-slate-950/60 border border-slate-800 hover:border-indigo-500/50 text-left transition space-y-2"
                >
                  <div className="text-sm font-semibold text-white">Offline Root CSR (Production)</div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Generate an Intermediate CA keypair inside CryptKeeper, export the CSR, and sign it with your air-gapped Root CA.
                  </p>
                </button>
                <button
                  onClick={() => setPanel('import')}
                  className="p-5 rounded-xl bg-slate-950/60 border border-slate-800 hover:border-indigo-500/50 text-left transition space-y-2"
                >
                  <div className="text-sm font-semibold text-white">Import Existing Sub-CA</div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Bring an already-signed Intermediate CA certificate, private key, and chain into CryptKeeper.
                  </p>
                </button>
              </div>
              <button
                onClick={handleQuickDev}
                className="text-xs font-semibold text-indigo-400 hover:text-indigo-300 flex items-center gap-1.5 pt-1"
              >
                → Get Started with a Quick Dev Authority (auto-signed for local testing)
              </button>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {intermediates.map((ca) => (
              <div key={ca.id} className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <Award className="w-4 h-4 text-indigo-400" />
                      <span className="text-sm font-semibold text-white">{ca.name}</span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                          ca.status === 'active'
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                            : ca.status === 'disabled'
                              ? 'bg-slate-500/15 text-slate-400 border-slate-600/40'
                              : 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                        }`}
                      >
                        {ca.status === 'active'
                          ? 'ACTIVE'
                          : ca.status === 'disabled'
                            ? 'DISABLED'
                            : 'PENDING EXTERNAL ROOT SIGN'}
                      </span>
                    </div>
                    <div className="text-xs text-slate-400 mt-1">
                      CN={ca.common_name} · {ca.algorithm}
                      {ca.not_after && ` · Expires ${new Date(ca.not_after).toLocaleDateString()}`}
                    </div>
                  </div>
                </div>

                {ca.status === 'pending_csr' && ca.csr_pem && (
                  <div className="space-y-2 pt-2 border-t border-slate-800">
                    <div className="flex justify-between items-center">
                      <span className="text-xs text-amber-300">PKCS#10 CSR (sign with your offline Root CA)</span>
                      <button onClick={() => copyText(ca.csr_pem!, 'Sub-CA CSR')} className="text-xs text-indigo-400 flex items-center gap-1">
                        <Copy className="w-3 h-3" /> Copy CSR
                      </button>
                    </div>
                    <pre className="text-[10px] font-mono text-slate-400 bg-slate-950 p-2 rounded max-h-24 overflow-y-auto">{ca.csr_pem}</pre>
                    <button
                      onClick={() => setActivatingId(activatingId === ca.id ? null : ca.id)}
                      className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white"
                    >
                      Upload Signed Certificate &amp; Activate
                    </button>
                    {activatingId === ca.id && (
                      <form onSubmit={handleActivate} className="space-y-2 pt-2">
                        <textarea required rows={3} placeholder="Paste Signed Intermediate Cert PEM" value={signedCertPEM} onChange={(e) => setSignedCertPEM(e.target.value)} className="w-full p-2 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-white" />
                        <textarea rows={3} placeholder="Paste External Root CA PEM Chain" value={rootChainPEM} onChange={(e) => setRootChainPEM(e.target.value)} className="w-full p-2 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-white" />
                        <button type="submit" className="px-3.5 py-1.5 rounded-lg bg-indigo-600 text-xs font-medium text-white">Verify &amp; Activate Sub-CA</button>
                      </form>
                    )}
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800">
                  <div className="flex flex-wrap gap-2">
                    {ca.status === 'active' && (
                      <button
                        onClick={() => {
                          setIssueSubId(ca.id);
                          setIssuedBundle(null);
                          setPanel('issue');
                        }}
                        className="px-3 py-1.5 rounded-lg bg-indigo-600/20 hover:bg-indigo-600/30 border border-indigo-500/30 text-xs text-indigo-300"
                      >
                        Issue Cert
                      </button>
                    )}
                    {ca.status !== 'pending_csr' && (
                      <>
                        <button onClick={() => handleViewChain(ca)} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200">
                          CA Chain PEM
                        </button>
                        <button onClick={() => handleViewCRL(ca)} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200">
                          Live CRL
                        </button>
                      </>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    {ca.status !== 'pending_csr' && (
                      <button
                        onClick={() => handleToggleIntermediateStatus(ca)}
                        title={ca.status === 'active' ? 'Disable Sub-CA (excludes from issuance & KMIP mTLS)' : 'Re-enable Sub-CA'}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 flex items-center gap-1"
                      >
                        <Power className="w-3.5 h-3.5" />
                        {ca.status === 'active' ? 'Disable' : 'Enable'}
                      </button>
                    )}
                    <button
                      onClick={() => handleDeleteIntermediate(ca)}
                      title="Delete Intermediate CA"
                      className="p-1.5 rounded-lg bg-red-500/10 hover:bg-red-500/20 border border-red-500/20 text-red-400"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Enterprise Full-Width Paginated Issued Certificates Table */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-2xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <FileCheck2 className="w-4 h-4 text-emerald-400" />
            Issued Certificates ({filteredCerts.length})
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[220px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={certSearch}
                onChange={(e) => { setCertSearch(e.target.value); setCertPage(1); }}
                placeholder="Search CN, serial, issuer, profile..."
                className="w-full pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
              />
            </div>
            <select
              value={certStatusFilter}
              onChange={(e) => { setCertStatusFilter(e.target.value as typeof certStatusFilter); setCertPage(1); }}
              className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-white"
            >
              <option value="all">All Statuses</option>
              <option value="valid">Valid</option>
              <option value="revoked">Revoked</option>
            </select>
          </div>
        </div>

        {filteredCerts.length === 0 ? (
          <p className="text-sm text-slate-500 py-12 text-center">No certificates match the current filter.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800/90 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="py-3 px-5">Common Name</th>
                  <th className="py-3 px-4">Profile</th>
                  <th className="py-3 px-4">Algorithm</th>
                  <th className="py-3 px-4">Issuer Sub-CA</th>
                  <th className="py-3 px-4">Validity</th>
                  <th className="py-3 px-5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {pagedCerts.map((c) => {
                  const totalMs = Math.max(1, new Date(c.not_after).getTime() - new Date(c.not_before).getTime());
                  const remainMs = Math.max(0, new Date(c.not_after).getTime() - Date.now());
                  const pct = Math.min(100, Math.round((remainMs / totalMs) * 100));
                  const daysLeft = Math.ceil(remainMs / (1000 * 60 * 60 * 24));
                  const barColor = c.revoked || daysLeft <= 0 ? 'bg-red-500' : daysLeft <= 30 ? 'bg-amber-500' : 'bg-emerald-500';
                  return (
                    <tr
                      key={c.id}
                      onClick={() => {
                        setSelectedCert(c);
                        setPqcVerifyMsg('');
                      }}
                      className={`cursor-pointer transition ${
                        selectedCert?.id === c.id ? 'bg-indigo-500/10' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-3.5 px-5">
                        <div className="font-medium text-sm text-white">{c.common_name}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5">Serial {c.serial_number.slice(0, 14)}…</div>
                      </td>
                      <td className="py-3.5 px-4">
                        <span className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 text-[11px]">
                          {c.profile}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-slate-300">
                        <div className="flex items-center gap-1.5">
                          <span>{c.algorithm}</span>
                          {c.algorithm?.includes('ML-DSA') && (
                            <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-semibold">
                              PQC
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 text-slate-400">{c.intermediate_name}</td>
                      <td className="py-3.5 px-4">
                        <div className="flex items-center gap-2 w-32">
                          <div className="flex-1 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                            <div className={`h-full ${barColor}`} style={{ width: `${c.revoked ? 100 : pct}%` }} />
                          </div>
                          <span className="text-[11px] text-slate-400 shrink-0">
                            {c.revoked ? 'revoked' : `${daysLeft}d`}
                          </span>
                        </div>
                      </td>
                      <td className="py-3.5 px-5 text-right">
                        {c.revoked ? (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-red-500/10 text-red-400 border border-red-500/30 text-[11px] font-medium">
                            <span className="w-1.5 h-1.5 rounded-full bg-red-500" /> Revoked
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-[11px] font-medium">
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" /> Valid
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <TablePagination
          total={filteredCerts.length}
          page={certPage}
          pageSize={certPageSize}
          onPageChange={setCertPage}
          onPageSizeChange={setCertPageSize}
        />
      </div>

      {/* Slide-Over Certificate Object Drawer */}
      <SlideOverDrawer
        open={!!selectedCert}
        onClose={() => setSelectedCert(null)}
        title={selectedCert?.common_name || ''}
        subtitle={selectedCert ? `Serial: ${selectedCert.serial_number} · Issuer: ${selectedCert.intermediate_name}` : ''}
        headerExtra={
          selectedCert && (
            <span
              className={`px-2 py-0.5 rounded-full text-xs border ${
                selectedCert.revoked
                  ? 'bg-red-500/10 text-red-400 border-red-500/30'
                  : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
              }`}
            >
              {selectedCert.revoked ? 'Revoked' : 'Valid'}
            </span>
          )
        }
      >
        {selectedCert && (
          <>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800">
                <div className="text-slate-500">Profile</div>
                <div className="font-semibold text-white mt-1">{selectedCert.profile}</div>
              </div>
              <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800">
                <div className="text-slate-500">Algorithm</div>
                <div className="font-semibold text-white mt-1">{selectedCert.algorithm}</div>
              </div>
              <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800">
                <div className="text-slate-500">Not Before</div>
                <div className="font-semibold text-white mt-1">{new Date(selectedCert.not_before).toLocaleString()}</div>
              </div>
              <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800">
                <div className="text-slate-500">Not After (Expiry)</div>
                <div className="font-semibold text-white mt-1">{new Date(selectedCert.not_after).toLocaleString()}</div>
              </div>
            </div>

            {selectedCert.algorithm?.includes('ML-DSA') && (
              <div className="p-4 rounded-xl bg-indigo-500/10 border border-indigo-500/30 space-y-2">
                <div className="text-xs font-semibold text-indigo-300">Hybrid Post-Quantum X.509 Signatures</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                  <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                    <div className="text-[10px] uppercase text-slate-500">Classical Signature</div>
                    <div className="font-semibold text-white mt-0.5">ECDSA-P256 (SHA-256)</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/80 border border-indigo-500/30">
                    <div className="text-[10px] uppercase text-indigo-400">Post-Quantum Extension</div>
                    <div className="font-semibold text-white mt-0.5">NIST FIPS 204 ML-DSA-65</div>
                  </div>
                </div>
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              {selectedCert.algorithm.includes('ML-DSA') && (
                <button
                  onClick={async () => {
                    setError('');
                    try {
                      const res = await api.post<{ pqc_valid: boolean; detail: string }>(`/pki/v2/certificates/${selectedCert.id}/verify-pqc`);
                      setPqcVerifyMsg(res.pqc_valid ? `VALID:${res.detail}` : `INVALID:${res.detail}`);
                    } catch (err) {
                      setPqcVerifyMsg(`INVALID:${err instanceof Error ? err.message : 'PQC verify failed'}`);
                    }
                  }}
                  className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white"
                >
                  Verify PQC Signature
                </button>
              )}
              <button
                onClick={() => copyText(selectedCert.certificate_pem, 'Certificate PEM')}
                className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white flex items-center gap-1.5"
              >
                <Copy className="w-3.5 h-3.5" /> Copy PEM
              </button>
              {!selectedCert.revoked && (
                <button
                  onClick={async () => {
                    await handleRevoke(selectedCert.id);
                    setSelectedCert(null);
                  }}
                  className="px-3.5 py-2 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 text-xs flex items-center gap-1.5"
                >
                  <ShieldAlert className="w-3.5 h-3.5" /> Revoke Certificate
                </button>
              )}
            </div>

            {pqcVerifyMsg && (
              <div
                className={`p-3 rounded-xl border text-xs ${
                  pqcVerifyMsg.startsWith('INVALID:')
                    ? 'bg-red-500/10 border-red-500/30 text-red-400'
                    : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                }`}
              >
                {pqcVerifyMsg.replace(/^(VALID|INVALID):/, '')}
              </div>
            )}

            <TagEditor
              tags={selectedCert.tags || {}}
              onSave={async (nextTags) => {
                setError('');
                try {
                  const updated = await api.put<IssuedCertificate>(`/pki/v2/certificates/${selectedCert.id}/tags`, { tags: nextTags });
                  setSelectedCert(updated);
                  setNotice('Updated certificate metadata tags');
                  await load();
                } catch (err) {
                  setError(err instanceof Error ? err.message : 'Failed to update certificate tags');
                }
              }}
            />

            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-slate-400">X.509 Certificate PEM</div>
              <pre className="font-mono text-[11px] text-emerald-300 bg-slate-950 border border-slate-800 p-3.5 rounded-xl overflow-x-auto max-h-72">
                {selectedCert.certificate_pem}
              </pre>
            </div>
          </>
        )}
      </SlideOverDrawer>
    </div>
  );
};
