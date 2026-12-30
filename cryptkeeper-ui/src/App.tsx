import React, { useEffect, useState } from 'react';
import {
  LayoutDashboard,
  KeyRound,
  Database,
  Award,
  Network,
  FolderKey,
  Shuffle,
  Users,
  HardDrive,
  BookOpen,
  Sun,
  Moon,
  LogOut,
  Search,
  ChevronRight,
  ChevronDown,
  Webhook,
  ExternalLink,
  Terminal,
  SlidersHorizontal,
} from 'lucide-react';
import { api, clearAuthSession, getToken, getUsername, setAuthSession } from './api';
import {
  PendingCLIAuth,
  clearPendingCLIAuth,
  extractCLIAuthFromLocation,
  loadPendingCLIAuth,
  submitTokenToCLICallback,
} from './utils/cliAuth';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { KmsPage } from './pages/KmsPage';
import { BackendsPage } from './pages/BackendsPage';
import { PkiPage } from './pages/PkiPage';
import { KmipPage } from './pages/KmipPage';
import { SecretsPage } from './pages/SecretsPage';
import { TransformPage } from './pages/TransformPage';
import { AccessPage } from './pages/AccessPage';
import { WalAuditPage } from './pages/WalAuditPage';
import { IntegrationsPage } from './pages/IntegrationsPage';
import { AdminPage } from './pages/AdminPage';
import { GuideSidebar } from './components/GuideSidebar';
import { CliDrawer } from './components/CliDrawer';
import { CommandPalette } from './components/CommandPalette';

const NAV_GROUPS = [
  {
    label: 'Platform',
    items: [{ id: 'overview', label: 'Overview', icon: LayoutDashboard }],
  },
  {
    label: 'Key Management',
    items: [
      { id: 'kms', label: 'KMS & PQC Keys', icon: KeyRound },
      { id: 'kmip', label: 'KMIP Server', icon: Network },
      { id: 'transform', label: 'Transform (FPE)', icon: Shuffle },
      { id: 'backends', label: 'Storage Backends', icon: Database },
    ],
  },
  {
    label: 'Secrets & PKI',
    items: [
      { id: 'secrets', label: 'Secrets Vault', icon: FolderKey },
      { id: 'pki', label: 'PKI & Sub-CAs', icon: Award },
    ],
  },
  {
    label: 'Governance',
    items: [
      { id: 'access', label: 'Access & RBAC', icon: Users },
      { id: 'wal', label: 'WAL & Audit', icon: HardDrive },
      { id: 'integrations', label: 'Integrations', icon: Webhook },
      { id: 'admin', label: 'Admin Settings', icon: SlidersHorizontal },
    ],
  },
];

const VALID_TABS = new Set(NAV_GROUPS.flatMap((g) => g.items.map((n) => n.id)));

function getTabFromHash(): string {
  const raw = window.location.hash.replace(/^#\/?/, '').split('?')[0];
  return VALID_TABS.has(raw) ? raw : 'overview';
}

export default function App() {
  const [authed, setAuthed] = useState<boolean>(!!getToken());
  const [username, setUsername] = useState<string>(getUsername());
  const [tab, setTabState] = useState<string>(getTabFromHash);
  const [guideOpen, setGuideOpen] = useState<boolean>(() => {
    return localStorage.getItem('ck_guide_open') === 'true';
  });
  const [paletteOpen, setPaletteOpen] = useState<boolean>(false);
  const [sealed, setSealed] = useState<boolean>(false);
  const [features, setFeatures] = useState<Record<string, boolean>>({
    transform: true,
    sync: true,
    pki: true,
    acme: true,
    kmip: true,
    webhooks: true,
    siem: true,
    quorum_destroy: true,
  });
  const [cliAuthReq, setCliAuthReq] = useState<PendingCLIAuth | null>(() => extractCLIAuthFromLocation());
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('ck_theme');
    return saved === 'light' ? 'light' : 'dark';
  });

  const toggleGroup = (label: string) =>
    setCollapsedGroups((prev) => ({ ...prev, [label]: !prev[label] }));

  useEffect(() => {
    localStorage.setItem('ck_guide_open', String(guideOpen));
  }, [guideOpen]);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'light') {
      root.classList.remove('dark');
      root.classList.add('light');
    } else {
      root.classList.remove('light');
      root.classList.add('dark');
    }
    localStorage.setItem('ck_theme', theme);
  }, [theme]);

  const setTab = (next: string) => {
    const target = VALID_TABS.has(next) ? next : 'overview';
    if (window.location.hash !== `#/${target}`) {
      window.location.hash = `#/${target}`;
    }
    setTabState(target);
  };

  useEffect(() => {
    const syncHash = () => {
      const hash = window.location.hash;
      const qIdx = hash.indexOf('?');
      if (qIdx !== -1) {
        const params = new URLSearchParams(hash.slice(qIdx + 1));
        const ssoToken = params.get('sso_token');
        const ssoUser = params.get('sso_user') || 'sso-user';
        if (ssoToken) {
          setAuthSession(ssoToken, ssoUser);
          setUsername(ssoUser);
          setAuthed(true);
          const pending = loadPendingCLIAuth();
          if (pending) {
            submitTokenToCLICallback(pending, ssoToken, ssoUser, 'sso');
            return;
          }
          window.location.hash = '#/overview';
          setTabState('overview');
          return;
        }
      }
      const cli = extractCLIAuthFromLocation();
      if (cli) {
        setCliAuthReq(cli);
      }
      setTabState(getTabFromHash());
    };
    syncHash();
    window.addEventListener('hashchange', syncHash);
    if (!window.location.hash) {
      window.location.hash = `#/${tab}`;
    }
    return () => window.removeEventListener('hashchange', syncHash);
  }, []);

  useEffect(() => {
    if (!authed) {
      setPaletteOpen(false);
      return;
    }
    api
      .get<{ sealed: boolean }>('/admin/seal/status')
      .then((s) => setSealed(!!s?.sealed))
      .catch(() => {});
    api
      .get<Record<string, boolean>>('/admin/features')
      .then((f) => {
        if (f) setFeatures(f);
      })
      .catch(() => {});

    const onFeaturesUpdated = (e: Event) => {
      const detail = (e as CustomEvent<Record<string, boolean>>).detail;
      if (detail) setFeatures(detail);
    };
    const onSealUpdated = (e: Event) => {
      const detail = (e as CustomEvent<{ sealed: boolean }>).detail;
      if (detail && typeof detail.sealed === 'boolean') setSealed(detail.sealed);
    };
    const onUnauth = () => setAuthed(false);
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('ck:features-updated', onFeaturesUpdated);
    window.addEventListener('ck:seal-updated', onSealUpdated);
    window.addEventListener('ck:unauthorized', onUnauth);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('ck:features-updated', onFeaturesUpdated);
      window.removeEventListener('ck:seal-updated', onSealUpdated);
      window.removeEventListener('ck:unauthorized', onUnauth);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [authed]);

  if (!authed) {
    return (
      <LoginPage
        onAuthenticated={(u) => {
          setUsername(u);
          setAuthed(true);
        }}
      />
    );
  }

  if (cliAuthReq) {
    const currentTok = getToken();
    return (
      <div className="min-h-screen bg-slate-950 flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-2xl space-y-5">
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-xl bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center shrink-0">
              <Terminal className="w-5 h-5 text-indigo-400" />
            </div>
            <div>
              <h1 className="text-lg font-semibold text-white">Authorize CryptKeeper CLI</h1>
              <p className="text-xs text-slate-400">Signed in as <span className="text-white font-medium">{username || 'user'}</span></p>
            </div>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">
            A local <code className="px-1.5 py-0.5 rounded bg-slate-950 text-indigo-300 text-xs">cryptkeeper-cli</code> session is requesting credentials via{' '}
            <code className="px-1.5 py-0.5 rounded bg-slate-950 text-slate-300 text-xs">{cliAuthReq.callback}</code>.
          </p>
          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => {
                clearPendingCLIAuth();
                setCliAuthReq(null);
                window.history.replaceState(null, '', window.location.pathname + '#/overview');
                setTabState('overview');
              }}
              className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-300"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => {
                if (currentTok) {
                  submitTokenToCLICallback(cliAuthReq, currentTok, username || 'user', 'browser');
                }
              }}
              className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white"
            >
              Authorize CLI as {username || 'user'}
            </button>
          </div>
        </div>
      </div>
    );
  }

  const activeMeta = (() => {
    for (const g of NAV_GROUPS) {
      const found = g.items.find((i) => i.id === tab);
      if (found) return { group: g.label, label: found.label };
    }
    return { group: 'Platform', label: 'Overview' };
  })();
  const initials = (username || 'U').slice(0, 2).toUpperCase();

  return (
    <div className="h-screen bg-slate-950 text-slate-100 flex overflow-hidden">
      {/* Left Navigation Sidebar — Clean editorial docs style */}
      <aside className="ck-sidebar w-64 shrink-0 bg-slate-900/60 border-r border-slate-800/80 flex flex-col">
        <div className="px-4 pt-4 pb-3 space-y-3">
          <div className="flex items-center justify-between px-1">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 rounded-lg bg-[#0078D4] text-white font-bold text-xs flex items-center justify-center shadow-sm">
                CK
              </div>
              <span className="text-[15px] font-semibold tracking-tight text-white">CryptKeeper</span>
              <span className="px-1.5 py-0.5 rounded-md bg-indigo-500/10 border border-indigo-500/20 text-[10px] font-semibold uppercase tracking-wider text-indigo-300">
                v2
              </span>
            </div>
          </div>

          <button
            onClick={() => setPaletteOpen(true)}
            className="w-full px-3 py-1.5 rounded-lg bg-slate-950/70 border border-slate-800 hover:border-indigo-500/40 text-xs text-slate-400 hover:text-white flex items-center justify-between transition"
          >
            <span className="flex items-center gap-2">
              <Search className="w-3.5 h-3.5 opacity-70" /> Search console...
            </span>
            <kbd className="px-1.5 py-0.5 rounded bg-slate-800/80 text-[10px] font-mono text-slate-400">⌘K</kbd>
          </button>
        </div>

        <nav className="flex-1 px-3 py-2 space-y-4 overflow-y-auto">
          {NAV_GROUPS.map((group) => {
            const isCollapsed = !!collapsedGroups[group.label];
            return (
              <div key={group.label} className="space-y-0.5">
                <button
                  onClick={() => toggleGroup(group.label)}
                  className="w-full flex items-center justify-between px-2.5 py-1 text-[12px] font-semibold text-slate-200 hover:text-white transition"
                >
                  <span>{group.label}</span>
                  <ChevronDown
                    className={`w-3.5 h-3.5 text-slate-500 transition-transform ${isCollapsed ? '-rotate-90' : ''}`}
                  />
                </button>
                {!isCollapsed && (
                  <div className="space-y-0.5 pt-0.5">
                    {group.items
                      .filter(({ id }) => {
                        if (id === 'transform' && features.transform === false) return false;
                        if (id === 'pki' && features.pki === false) return false;
                        if (id === 'kmip' && features.kmip === false) return false;
                        return true;
                      })
                      .map(({ id, label, icon: Icon }) => (
                      <button
                        key={id}
                        onClick={() => setTab(id)}
                        className={`ck-nav-item w-full flex items-center gap-2.5 pl-3 pr-2.5 py-1.5 rounded-r-lg text-[13px] transition ${
                          tab === id
                            ? 'ck-nav-item-active'
                            : 'text-slate-400 hover:text-white hover:bg-slate-800/50'
                        }`}
                      >
                        <Icon className="w-3.5 h-3.5 shrink-0 opacity-80" />
                        <span className="truncate">{label}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </nav>

        <div className="px-4 py-2.5 border-t border-slate-800/70 space-y-1 text-[12px]">
          <a
            href="https://vdplabs.dev/projects/cryptkeeper"
            target="_blank"
            rel="noreferrer"
            className="flex items-center justify-between px-1.5 py-1 rounded-md text-slate-400 hover:text-white transition"
          >
            <span>Documentation</span>
            <ExternalLink className="w-3 h-3 opacity-60" />
          </a>
          <a
            href="https://github.com/cryptkeeperhq/cryptkeeper"
            target="_blank"
            rel="noreferrer"
            className="flex items-center justify-between px-1.5 py-1 rounded-md text-slate-400 hover:text-white transition"
          >
            <span>GitHub: cryptkeeper</span>
            <ExternalLink className="w-3 h-3 opacity-60" />
          </a>
        </div>

        <div className="px-4 py-3 border-t border-slate-800/80 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded-full bg-[#0078D4] text-white text-[11px] font-semibold flex items-center justify-center shrink-0">
              {initials}
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-white truncate">{username}</div>
              <div className={`text-[11px] ${sealed ? 'text-amber-400' : 'text-emerald-400'}`}>
                ● {sealed ? 'Sealed' : 'Unsealed'}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-0.5">
            <button
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              title={theme === 'dark' ? 'Switch to Light theme' : 'Switch to Dark theme'}
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
            >
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5 text-amber-400" /> : <Moon className="w-3.5 h-3.5 text-[#0078D4]" />}
            </button>
            <button
              onClick={() => {
                clearAuthSession();
                setAuthed(false);
              }}
              title="Sign out"
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </aside>

      {/* Center Column: Clean Editorial Header + Scrollable Main Content + Persistent Bottom CLI Drawer */}
      <div className="flex-1 min-w-0 flex flex-col overflow-hidden">
        <header className="ck-topbar px-8 py-3 border-b border-slate-800/80 flex items-center justify-between shrink-0 bg-slate-900/40">
          <div className="flex items-center gap-1.5 text-xs">
            <span className="text-indigo-400 font-medium">{activeMeta.group}</span>
            <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
            <span className="font-medium text-white">{activeMeta.label}</span>
          </div>
          {!guideOpen && (
            <button
              onClick={() => setGuideOpen(true)}
              className="px-3 py-1 rounded-lg bg-slate-900 border border-slate-800 hover:border-indigo-500/40 text-xs text-indigo-300 flex items-center gap-1.5 transition"
            >
              <BookOpen className="w-3.5 h-3.5" /> Show Guide
            </button>
          )}
        </header>

        <main className="flex-1 min-w-0 px-8 py-7 overflow-y-auto">
          <div className="max-w-6xl mx-auto">
            {tab === 'overview' && <OverviewPage onNavigate={setTab} />}
            {tab === 'kms' && <KmsPage />}
            {tab === 'transform' && (features.transform === false ? <OverviewPage onNavigate={setTab} /> : <TransformPage />)}
            {tab === 'backends' && <BackendsPage />}
            {tab === 'pki' && (features.pki === false ? <OverviewPage onNavigate={setTab} /> : <PkiPage />)}
            {tab === 'kmip' && (features.kmip === false ? <OverviewPage onNavigate={setTab} /> : <KmipPage />)}
            {tab === 'secrets' && <SecretsPage />}
            {tab === 'access' && <AccessPage />}
            {tab === 'wal' && <WalAuditPage />}
            {tab === 'integrations' && <IntegrationsPage />}
            {tab === 'admin' && <AdminPage />}
          </div>
        </main>

        <CliDrawer tab={tab} />
      </div>

      {/* Right Educational & Nudge Sidebar */}
      <GuideSidebar
        tab={tab}
        open={guideOpen}
        onClose={() => setGuideOpen(false)}
        onNavigate={setTab}
      />

      {/* Linear-style Cmd+K Command Palette */}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={setTab}
        features={features}
      />
    </div>
  );
}
