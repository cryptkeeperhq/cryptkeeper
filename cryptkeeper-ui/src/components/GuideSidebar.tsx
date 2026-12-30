import React, { useEffect, useState } from 'react';
import { BookOpen, X, Lightbulb, ArrowRight, ShieldCheck, Cpu, Sparkles, CheckCircle2 } from 'lucide-react';
import { api } from '../api';
import { BackendInfo, IntermediateCA, ManagedKey, WALStatus } from '../types';

interface GuideContent {
  title: string;
  badge: string;
  summary: string;
  concepts: { heading: string; body: string }[];
  nudge?: { label: string; targetTab: string; hint: string };
}

const GUIDES: Record<string, GuideContent> = {
  overview: {
    title: 'Welcome to CryptKeeper',
    badge: 'Getting Started',
    summary:
      'CryptKeeper unifies a Secrets Vault, Post-Quantum Key Management (KMaaS), an OASIS KMIP Server, and an Intermediate PKI — all backed by an encrypted Write-Ahead Log.',
    concepts: [
      {
        heading: '1. Create a Post-Quantum Key',
        body: 'Head to KMS & PQC Keys to generate an ML-KEM-768 or ML-DSA-65 key and test live encryption, signing, or KEM encapsulation.',
      },
      {
        heading: '2. Connect a Storage Backend',
        body: 'Use PostgreSQL (durable), In-Memory (ephemeral RAM), SoftHSM/PKCS#11, or AWS/Azure/GCP KMS as your Root of Trust.',
      },
      {
        heading: '3. Issue mTLS & KMIP Certs',
        body: 'Store a signed Intermediate CA under PKI & Sub-CAs (keeping your Root CA offline) and issue client certs for KMIP or code signing.',
      },
      {
        heading: '4. Audit with the Encrypted WAL',
        body: 'Every mutation is fsynced to an AEAD-encrypted, SHA-256 hash-chained Write-Ahead Log before committing.',
      },
    ],
    nudge: {
      label: 'Try creating your first PQC key',
      targetTab: 'kms',
      hint: 'Recommended first step',
    },
  },
  kms: {
    title: 'Post-Quantum & KMaaS Guide',
    badge: 'NIST FIPS 203 / 204',
    summary:
      'Key Management as a Service (KMaaS) keeps private key material inside CryptKeeper while apps call Encrypt, Decrypt, Sign, or Encapsulate over API or KMIP.',
    concepts: [
      {
        heading: 'Why Post-Quantum (PQC)?',
        body: 'Adversaries can "Harvest Now, Decrypt Later" — capturing RSA/ECC traffic today to break with future quantum computers. NIST standardized ML-KEM and ML-DSA to stop this.',
      },
      {
        heading: 'ML-KEM-768 / 1024 (FIPS 203)',
        body: 'Lattice-based Key Encapsulation Mechanism (formerly Kyber). Used to establish quantum-safe shared secrets and hybrid KEM-DEM encryption.',
      },
      {
        heading: 'X25519-ML-KEM-768 (Hybrid)',
        body: 'Combines classical X25519 with ML-KEM-768. Even if one algorithm were ever weakened, the other still protects your data — ideal for production migration.',
      },
      {
        heading: 'ML-DSA-65 / 87 (FIPS 204)',
        body: 'Quantum-resistant digital signatures (formerly Dilithium) for signing software, tokens, and documents.',
      },
      {
        heading: 'Safe Key Rotation',
        body: 'Rotating creates v2, v3, etc. New encryptions use the latest version, while older ciphertexts (ck:v1:...) still decrypt seamlessly.',
      },
    ],
    nudge: {
      label: 'Configure HSM or Cloud KMS roots',
      targetTab: 'backends',
      hint: 'Pair PQC with hardware roots of trust',
    },
  },
  transform: {
    title: 'Transform Engine (FF1, Blind Index, LLM Guard)',
    badge: 'NIST SP 800-38G FF1',
    summary:
      'Built on top of your CryptKeeper KMS keys. Protect structured PII, run exact-match queries on encrypted columns, or scrub prompts before sending them to external LLMs.',
    concepts: [
      {
        heading: 'NIST FF1 FPE & PCI-DSS BIN Preservation',
        body: 'FF1 (10-round Feistel) is the NIST-recommended FPE standard (replacing deprecated FF3-1). Preserve the first 6 BIN digits and last 4 digits of credit cards while FF1-encrypting only the middle digits — with optional per-record tweaks.',
      },
      {
        heading: 'Blind Indexing (Exact-Match Search)',
        body: 'Computes a keyed HMAC-SHA256 pseudonym (idx_...) so databases can run WHERE email_idx = ? and JOINs without ever storing plaintext.',
      },
      {
        heading: 'Convergent & Expiring Tokenization',
        body: 'Replaces sensitive data with KMS-encrypted tok_... tokens. Enable Convergent mode for deterministic deduplication, and set a TTL for automatic GDPR/PCI expiration.',
      },
      {
        heading: 'JSON / Batch & LLM PII Guard',
        body: 'Transform nested JSON fields in one API call, or auto-redact SSNs, cards, emails, and phones from free-text LLM prompts and re-hydrate the response on the way back.',
      },
    ],
    nudge: {
      label: 'Manage backing KMS keys',
      targetTab: 'kms',
      hint: 'Transformations derive keys from KMS',
    },
  },
  backends: {
    title: 'Pluggable Storage Backends',
    badge: 'Root of Trust',
    summary:
      'Choose where key material lives or which HSM / Cloud KMS wraps your Key Encryption Keys (KEKs). You can mix backends per key or per tenant.',
    concepts: [
      {
        heading: 'HSM & Cloud KEK Wrapping',
        body: 'Cloud KMS and HSMs often lack native PQC support today. CryptKeeper solves this by having SoftHSM, AWS KMS, Azure Managed HSM, or GCP KMS wrap the KEK protecting your PQC keys.',
      },
      {
        heading: 'PostgreSQL vs. In-Memory',
        body: 'Use PostgreSQL for durable keys persisted to disk + WAL. Use In-Memory (RAM-only) for ephemeral CI/CD or ultra-low-latency keys that vanish on restart.',
      },
      {
        heading: 'Multi-Tenancy & Cloud EKM',
        body: 'Isolate business units or customers into Tenants, each with its own default backend. External clouds can call /api/ekm/v1/keys/{id}/wrap (Hold Your Own Key).',
      },
    ],
    nudge: {
      label: 'Create a key on a chosen backend',
      targetTab: 'kms',
      hint: 'Pick memory, postgres, or cloud KMS',
    },
  },
  pki: {
    title: 'Enterprise PKI & Sub-CAs',
    badge: 'Offline Root Architecture',
    summary:
      'In production PKI, your Root CA stays offline in an air-gapped vault or HSM. CryptKeeper securely stores signed Intermediate (Subordinate) CAs to issue day-to-day certificates.',
    concepts: [
      {
        heading: 'CSR → External Sign → Activate',
        body: 'Generate an Intermediate CA key pair inside CryptKeeper, export the PKCS#10 CSR, sign it offline with your Root CA, and upload the signed cert. The private key never leaves CryptKeeper.',
      },
      {
        heading: 'Certificate Profiles',
        body: 'Pick purpose-built profiles: KMIP Client (mTLS for :5696), mTLS Access (services/users), TLS Server (HTTPS/gRPC with SANs), or Code Signing (binaries/containers).',
      },
      {
        heading: 'Revocation & Live CRLs',
        body: 'Revoking a compromised certificate immediately adds its serial number to the Sub-CA’s signed RFC 5280 X.509 v2 CRL.',
      },
    ],
    nudge: {
      label: 'Connect KMIP clients with issued certs',
      targetTab: 'kmip',
      hint: 'Use kmip-client profile for :5696',
    },
  },
  kmip: {
    title: 'OASIS KMIP 1.4 / 2.1 Server',
    badge: 'Enterprise Standard',
    summary:
      'KMIP (Key Management Interoperability Protocol) is the binary TTLV-over-mTLS standard used by enterprise infrastructure to talk to a central key manager.',
    concepts: [
      {
        heading: 'Who Speaks KMIP?',
        body: 'VMware vSphere/vSAN, MongoDB Enterprise, Nutanix, NetApp/Pure storage arrays, and backup appliances all natively integrate with KMIP on port 5696.',
      },
      {
        heading: 'Shared Key Ring with KMaaS',
        body: 'Every key in CryptKeeper KMaaS is immediately addressable via KMIP Locate, Get, Encrypt, Decrypt, Sign, Rekey, Revoke, and Destroy — including PQC extensions.',
      },
      {
        heading: 'mTLS Client Authentication',
        body: 'Issue a kmip-client certificate from PKI & Sub-CAs so your infrastructure authenticates to :5696 with mutual TLS.',
      },
    ],
    nudge: {
      label: 'Issue a KMIP client certificate',
      targetTab: 'pki',
      hint: 'Required for mTLS on :5696',
    },
  },
  secrets: {
    title: 'Secrets Vault (KV)',
    badge: 'Envelope Encrypted',
    summary:
      'Store application credentials, API keys, and connection strings organized in clean hierarchical namespaces.',
    concepts: [
      {
        heading: 'Envelope Encryption',
        body: 'Each namespace has its own Data Encryption Key (DEK), wrapped by CryptKeeper’s master barrier key. Raw secret values are never stored in plaintext.',
      },
      {
        heading: 'Why Separate from KMS & PKI?',
        body: 'Secrets Vault focuses purely on static/versioned KV secrets, while cryptographic keys live in KMS & PQC Keys and X.509 certificates live in PKI & Sub-CAs.',
      },
      {
        heading: 'Text, Key/Value, and JSON',
        body: 'A secret can be a single string, a set of named fields, or a JSON object/array. Editing writes a new encrypted version; previous versions stay in history.',
      },
    ],
    nudge: {
      label: 'Generate an API token for apps',
      targetTab: 'access',
      hint: 'Use ck_tok_... in CI/CD or services',
    },
  },
  access: {
    title: 'Granular Resource-Scoped RBAC',
    badge: 'Zero-HCL Least Privilege',
    summary:
      'Scope Users, API Tokens, and mTLS Certs down to exact secret namespaces, KMS key prefixes, and allowed actions — without writing HCL files.',
    concepts: [
      {
        heading: 'Namespace & Key Glob Patterns',
        body: 'Restrict a user or token to specific secret namespaces (e.g. /projects/foo/*, /projects/payments) or KMS key prefixes (e.g. billing-*, prod-pqc-kem). List APIs automatically filter out unauthorized resources.',
      },
      {
        heading: 'Action-Level Least Privilege',
        body: 'Optionally restrict a binding to specific actions like read/list only, or encrypt/decrypt without rotate/destroy.',
      },
      {
        heading: 'Machine API Tokens (ck_tok_...)',
        body: 'Generate revocable, resource-scoped bearer tokens for CI/CD pipelines, Cloud EKM, and microservices. Tokens are SHA-256 hashed at rest and shown only once.',
      },
      {
        heading: 'mTLS Certificate Principals',
        body: 'Bind an issued certificate’s Common Name (CN) directly to a scoped role so workloads authenticate with zero static passwords.',
      },
    ],
    nudge: {
      label: 'Verify audit & WAL integrity',
      targetTab: 'wal',
      hint: 'Every RBAC change is hash-chained',
    },
  },
  wal: {
    title: 'Encrypted Write-Ahead Log',
    badge: 'Zero-Loss Durability',
    summary:
      'Every secret write, key generation/rotation, PKI issuance, and RBAC change is written and fsynced to the WAL before acknowledging success.',
    concepts: [
      {
        heading: 'Tamper-Evident Hash Chain',
        body: 'Each record includes the SHA-256 hash of the previous record plus a CRC32-Castagnoli checksum. Modifying even 1 bit on disk breaks verification.',
      },
      {
        heading: 'AEAD-Encrypted at Rest',
        body: 'WAL payloads are encrypted with AES-256-GCM using a key derived from the master barrier key, with LSN || PrevHash bound as Additional Authenticated Data.',
      },
      {
        heading: 'One-Click Audit',
        body: 'Click "Verify WAL Integrity" (or run "wal verify" in the CLI drawer below) to cryptographically verify every segment from LSN #1 to the chain tip.',
      },
    ],
  },
};

interface Props {
  tab: string;
  open: boolean;
  onClose: () => void;
  onNavigate: (tab: string) => void;
}

export const GuideSidebar: React.FC<Props> = ({ tab, open, onClose, onNavigate }) => {
  const [doneSteps, setDoneSteps] = useState<boolean[]>([false, false, false, false]);

  useEffect(() => {
    if (!open) return;
    Promise.all([
      api.get<ManagedKey[]>('/kms/keys').catch(() => []),
      api.get<BackendInfo[]>('/kms/backends').catch(() => []),
      api.get<IntermediateCA[]>('/pki/v2/intermediates').catch(() => []),
      api.get<WALStatus>('/wal/status').catch(() => null),
    ]).then(([keys, backends, cas, wal]) => {
      const hasPqc = Array.isArray(keys) && keys.some((k) => k.is_pqc);
      const hasBackend = Array.isArray(backends) && backends.length >= 2;
      const hasCA = Array.isArray(cas) && cas.some((c) => c.status === 'active');
      const hasWal = (wal?.current_lsn ?? 0) > 0;
      setDoneSteps([hasPqc, hasBackend, hasCA, hasWal]);
    });
  }, [open, tab]);

  if (!open) return null;
  const guide = GUIDES[tab] || GUIDES.overview;
  const completedCount = doneSteps.filter(Boolean).length;

  // Dynamic state-aware CTA on Overview so it advances as the user completes steps
  const dynamicNudge = (() => {
    if (tab !== 'overview') return guide.nudge;
    if (!doneSteps[0]) return guide.nudge;
    if (!doneSteps[2]) return { label: 'Issue an Intermediate CA & KMIP cert', targetTab: 'pki', hint: 'Next milestone (Step 3)' };
    if (!doneSteps[3]) return { label: 'Verify your Encrypted WAL chain', targetTab: 'wal', hint: 'Next milestone (Step 4)' };
    return { label: 'Explore Transform Engine (FF1 & LLM Guard)', targetTab: 'transform', hint: 'All 4 core steps complete ✓' };
  })();

  return (
    <aside className="w-[350px] shrink-0 bg-slate-900/50 border-l border-slate-800/90 flex flex-col overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800/90 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <BookOpen className="w-4 h-4 text-indigo-400" />
          <span className="text-[13px] font-semibold uppercase tracking-wider text-slate-300">
            Learn &amp; Guide
          </span>
        </div>
        <button
          onClick={onClose}
          title="Hide guide"
          className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-5 space-y-5">
        <div>
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 text-xs font-semibold">
            {tab === 'kms' ? <Cpu className="w-3 h-3" /> : <Sparkles className="w-3 h-3" />}
            {guide.badge}
          </span>
          <h3 className="text-lg font-semibold text-white mt-2.5">{guide.title}</h3>
          <p className="text-sm text-slate-400 leading-relaxed mt-2">{guide.summary}</p>
        </div>

        <div className="space-y-3.5 pt-3 border-t border-slate-800/80">
          {tab === 'overview' && (
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span className="font-semibold uppercase tracking-wider">Setup Progress</span>
              <span className="font-mono text-emerald-400">{completedCount}/4 complete</span>
            </div>
          )}
          {guide.concepts.map((c, idx) => {
            const isDone = tab === 'overview' && doneSteps[idx];
            return (
              <div
                key={idx}
                className={`p-3.5 rounded-xl border space-y-1.5 ${
                  isDone
                    ? 'bg-emerald-500/5 border-emerald-500/30'
                    : 'bg-slate-950/70 border-slate-800/80'
                }`}
              >
                <div className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                  {isDone ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : (
                    <Lightbulb className="w-4 h-4 text-amber-400 shrink-0" />
                  )}
                  <span className={isDone ? 'line-through opacity-75' : ''}>{c.heading}</span>
                </div>
                <p className="text-[13.5px] text-slate-400 leading-relaxed">{c.body}</p>
              </div>
            );
          })}
        </div>

        {dynamicNudge && (
          <div className="p-4 rounded-xl bg-indigo-500/10 border border-indigo-500/30 space-y-2.5">
            <div className="text-xs font-semibold uppercase tracking-wider text-indigo-300 flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5" /> {dynamicNudge.hint}
            </div>
            <button
              onClick={() => onNavigate(dynamicNudge.targetTab)}
              className="w-full py-2.5 px-3.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-sm font-medium text-white flex items-center justify-between transition"
            >
              <span>{dynamicNudge.label}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        )}
      </div>
    </aside>
  );
};
