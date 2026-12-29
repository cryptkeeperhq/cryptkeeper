import React from 'react';
import { BookOpen, X, Lightbulb, ArrowRight, ShieldCheck, Cpu, Sparkles } from 'lucide-react';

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
    title: 'Transform Engine (FPE, Masking, Tokenization)',
    badge: 'Opt-In Data Protection',
    summary:
      'Built on top of your CryptKeeper KMS keys. Applications can use KMS directly or opt into the Transform Engine to protect structured PII without changing database schemas.',
    concepts: [
      {
        heading: 'FPE (NIST FF3-1)',
        body: 'Format-Preserving Encryption encrypts credit cards (4532-0151-1283-0366) or SSNs (123-45-6789) while preserving exact length, character set, and dashes — fully reversible via Decode.',
      },
      {
        heading: 'Masking (One-Way)',
        body: 'Redacts sensitive characters (e.g. ***-**-6789 or a****@company.com) for analytics, support UIs, and logs where original values are never needed back.',
      },
      {
        heading: 'Tokenization (Reversible)',
        body: 'Replaces sensitive data with opaque tok_... tokens backed by KMS-encrypted storage, keeping raw PII out of downstream databases.',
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
    ],
    nudge: {
      label: 'Generate an API token for apps',
      targetTab: 'access',
      hint: 'Use ck_tok_... in CI/CD or services',
    },
  },
  access: {
    title: 'Unified Tenant RBAC',
    badge: 'Zero-HCL Access',
    summary:
      'Simple, consistent Role-Based Access Control across KMS, PKI, KMIP, Secrets, and WAL — no brittle path-scoped HCL boilerplate.',
    concepts: [
      {
        heading: 'Built-in Least-Privilege Roles',
        body: 'Assign Administrator, KMS & KMIP Operator, PKI Operator, Secrets Editor, or Security Auditor scoped to a specific Tenant.',
      },
      {
        heading: 'Machine API Tokens (ck_tok_...)',
        body: 'Generate revocable bearer tokens for CI/CD pipelines, Cloud EKM, and microservices. Tokens are SHA-256 hashed at rest and shown only once.',
      },
      {
        heading: 'mTLS Certificate Principals',
        body: 'Bind an issued certificate’s Common Name (CN) directly to a role so workloads authenticate with zero static passwords.',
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
  if (!open) return null;
  const guide = GUIDES[tab] || GUIDES.overview;

  return (
    <aside className="w-80 shrink-0 bg-slate-900/50 border-l border-slate-800/90 flex flex-col overflow-hidden">
      <div className="px-4 py-4 border-b border-slate-800/90 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <BookOpen className="w-4 h-4 text-indigo-400" />
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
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

      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        <div>
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-semibold">
            {tab === 'kms' ? <Cpu className="w-2.5 h-2.5" /> : <Sparkles className="w-2.5 h-2.5" />}
            {guide.badge}
          </span>
          <h3 className="text-base font-semibold text-white mt-2">{guide.title}</h3>
          <p className="text-xs text-slate-400 leading-relaxed mt-1.5">{guide.summary}</p>
        </div>

        <div className="space-y-3 pt-2 border-t border-slate-800/80">
          {guide.concepts.map((c, idx) => (
            <div
              key={idx}
              className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1"
            >
              <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                <Lightbulb className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                <span>{c.heading}</span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">{c.body}</p>
            </div>
          ))}
        </div>

        {guide.nudge && (
          <div className="p-3.5 rounded-xl bg-indigo-500/10 border border-indigo-500/30 space-y-2">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-indigo-300 flex items-center gap-1">
              <ShieldCheck className="w-3 h-3" /> {guide.nudge.hint}
            </div>
            <button
              onClick={() => onNavigate(guide.nudge!.targetTab)}
              className="w-full py-2 px-3 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white flex items-center justify-between transition"
            >
              <span>{guide.nudge.label}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </div>
    </aside>
  );
};
