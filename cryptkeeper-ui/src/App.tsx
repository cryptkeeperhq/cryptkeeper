import React, { useEffect, useState } from 'react';
import {
  Shield,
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
} from 'lucide-react';
import { clearAuthSession, getToken, getUsername } from './api';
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
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('ck_theme');
    return saved === 'light' ? 'light' : 'dark';
  });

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
    const onHashChange = () => setTabState(getTabFromHash());
    window.addEventListener('hashchange', onHashChange);
    if (!window.location.hash) {
      window.location.hash = `#/${tab}`;
    }
    const activeMeta = (() => {
    for (const g of NAV_GROUPS) {
      const found = g.items.find((i) => i.id === tab);
      if (found) return { group: g.label, label: found.label };
    }
    return { group: 'Platform', label: 'Overview' };
  })();
  const initials = (username || 'U').slice(0, 2).toUpperCase();

  return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  useEffect(() => {
    const onUnauth = () => setAuthed(false);
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('ck:unauthorized', onUnauth);
    window.addEventListener('keydown', onKeyDown);
    const activeMeta = (() => {
    for (const g of NAV_GROUPS) {
      const found = g.items.find((i) => i.id === tab);
      if (found) return { group: g.label, label: found.label };
    }
    return { group: 'Platform', label: 'Overview' };
  })();
  const initials = (username || 'U').slice(0, 2).toUpperCase();

  return () => {
      window.removeEventListener('ck:unauthorized', onUnauth);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, []);

  if (!authed) {
    const activeMeta = (() => {
    for (const g of NAV_GROUPS) {
      const found = g.items.find((i) => i.id === tab);
      if (found) return { group: g.label, label: found.label };
    }
    return { group: 'Platform', label: 'Overview' };
  })();
  const initials = (username || 'U').slice(0, 2).toUpperCase();

  return (
      <LoginPage
        onAuthenticated={(u) => {
          setUsername(u);
          setAuthed(true);
        }}
      />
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
      {/* Left Navigation Sidebar */}
      <aside className="w-60 shrink-0 bg-slate-900/60 border-r border-slate-800/90 flex flex-col">
        <div className="px-5 py-5 border-b border-slate-800/90 space-y-3">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center">
              <Shield className="w-5 h-5 text-indigo-400" />
            </div>
            <div>
              <div className="text-sm font-semibold text-white leading-tight">CryptKeeper</div>
              <div className="text-[11px] text-slate-400">v2 · PQC KMaaS + KMIP</div>
            </div>
          </div>
          <button
            onClick={() => setPaletteOpen(true)}
            className="w-full px-3 py-1.5 rounded-lg bg-slate-950/70 border border-slate-800 hover:border-indigo-500/40 text-xs text-slate-400 hover:text-white flex items-center justify-between transition"
          >
            <span className="flex items-center gap-1.5">
              <Search className="w-3.5 h-3.5" /> Quick command...
            </span>
            <kbd className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-slate-300">⌘K</kbd>
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-5 overflow-y-auto">
          {NAV_GROUPS.map((group) => (
            <div key={group.label} className="space-y-1">
              <div className="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                {group.label}
              </div>
              {group.items.map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  onClick={() => setTab(id)}
                  className={`w-full flex items-center gap-3 px-3 py-2 rounded-xl text-sm font-medium transition ${
                    tab === id
                      ? 'bg-indigo-600/15 text-indigo-300 border border-indigo-500/30'
                      : 'text-slate-400 hover:text-white hover:bg-slate-800/60 border border-transparent'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{label}</span>
                </button>
              ))}
            </div>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-800/90 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-full bg-indigo-600 text-white text-xs font-semibold flex items-center justify-center shrink-0">
              {initials}
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-white truncate">{username}</div>
              <div className="text-[11px] text-emerald-400">● Unsealed</div>
            </div>
          </div>
          <div className="flex items-center gap-1">
            <button
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              title={theme === 'dark' ? 'Switch to Light theme' : 'Switch to Dark theme'}
              className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-indigo-400" />}
            </button>
            <button
              onClick={() => {
                clearAuthSession();
                setAuthed(false);
              }}
              title="Sign out"
              className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Center Column: Clean Breadcrumb Header + Scrollable Main Content + Persistent Bottom CLI Drawer */}
      <div className="flex-1 min-w-0 flex flex-col overflow-hidden">
        <div className="px-7 py-3 border-b border-slate-800/80 flex items-center justify-between shrink-0 bg-slate-900/40">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <span>{activeMeta.group}</span>
            <ChevronRight className="w-3.5 h-3.5 opacity-60" />
            <span className="font-medium text-white">{activeMeta.label}</span>
          </div>
          {!guideOpen && (
            <button
              onClick={() => setGuideOpen(true)}
              className="px-3 py-1 rounded-lg bg-slate-900 border border-slate-800 hover:border-indigo-500/40 text-xs text-indigo-300 flex items-center gap-1.5"
            >
              <BookOpen className="w-3.5 h-3.5" /> Show Guide
            </button>
          )}
        </div>

        <main className="flex-1 min-w-0 p-7 overflow-y-auto">
          <div className="max-w-6xl mx-auto">
            {tab === 'overview' && <OverviewPage onNavigate={setTab} />}
            {tab === 'kms' && <KmsPage />}
            {tab === 'transform' && <TransformPage />}
            {tab === 'backends' && <BackendsPage />}
            {tab === 'pki' && <PkiPage />}
            {tab === 'kmip' && <KmipPage />}
            {tab === 'secrets' && <SecretsPage />}
            {tab === 'access' && <AccessPage />}
            {tab === 'wal' && <WalAuditPage />}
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
      />
    </div>
  );
}
