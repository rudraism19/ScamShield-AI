import { useState } from 'react';
import {
  Activity,
  FileSearch,
  Flag,
  History,
  Home,
  Image,
  Layers,
  LayoutDashboard,
  Link2,
  Lock,
  Mail,
  Menu,
  MessageSquareWarning,
  Plus,
  RefreshCw,
  ScanSearch,
  X,
} from 'lucide-react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { BrandLogo } from '@/components/BrandLogo';
import { Button } from '@/components/ui/button';
import { useApiHealth } from '@/hooks/useApiHealth';
import { cn } from '@/utils/cn';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/scanner', label: 'Universal Scanner', icon: ScanSearch },
  { to: '/results', label: 'Threat Results', icon: FileSearch },
  { to: '/history', label: 'Local History', icon: History },
  { to: '/community-report', label: 'Report URL', icon: Flag },
  { to: '/privacy', label: 'Privacy Center', icon: Lock },
];

const QUICK_VECTORS = [
  { to: '/scanner?mode=message', label: 'Message Scanner', icon: MessageSquareWarning },
  { to: '/scanner?mode=url', label: 'URL Scanner', icon: Link2 },
  { to: '/scanner?mode=email', label: 'Email Scanner', icon: Mail },
  { to: '/scanner?mode=screenshot', label: 'Screenshot Scanner', icon: Image },
  { to: '/scanner?mode=combined', label: 'Combined Scanner', icon: Layers },
];

const ROUTE_HEADERS: Record<string, { title: string; subtitle: string }> = {
  '/dashboard': {
    title: 'Security Overview',
    subtitle: 'Browser-local threat telemetry and quick inspection entry points',
  },
  '/scanner': {
    title: 'Universal Scanner',
    subtitle: 'Analyze suspicious messages, URLs, emails, screenshots, and combined clues',
  },
  '/results': {
    title: 'Threat Analysis Report',
    subtitle: 'Structured risk breakdown, evidence, multilingual explanations, and PDF export',
  },
  '/history': {
    title: 'Local Scan History',
    subtitle: 'Search, filter, sort, export PDFs, and manage redacted browser-local records',
  },
  '/community-report': {
    title: 'Anonymous URL Reporting',
    subtitle: 'Log unverified suspicious links strictly inside your local browser storage',
  },
  '/privacy': {
    title: 'Privacy Center',
    subtitle: 'Zero-login disclosure, third-party API transparency, preferences, and local data deletion',
  },
};

export function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { health, refresh } = useApiHealth();
  const location = useLocation();

  const headerKey =
    Object.keys(ROUTE_HEADERS).find((path) => location.pathname.startsWith(path)) ??
    '/dashboard';
  const pageHeader = ROUTE_HEADERS[headerKey];

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between px-4 py-5">
      <div className="space-y-6">
        <div className="flex items-center justify-between px-1">
          <Link to="/" onClick={() => setSidebarOpen(false)}>
            <BrandLogo showTagline size="sm" />
          </Link>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
            aria-label="Close sidebar"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="space-y-1.5" aria-label="Workspace navigation">
          <p className="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Workspace
          </p>
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  cn(
                    'flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors',
                    isActive
                      ? 'bg-gradient-to-r from-blue-600/20 to-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                      : 'text-slate-400 border border-transparent hover:bg-navy-800/70 hover:text-slate-100'
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="space-y-1.5">
          <p className="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Scan Modes
          </p>
          {QUICK_VECTORS.map((vector) => {
            const Icon = vector.icon;
            const targetUrl = `${location.pathname}${location.search}`;
            const isActiveVector = targetUrl === vector.to;
            return (
              <Link
                key={vector.to}
                to={vector.to}
                onClick={() => setSidebarOpen(false)}
                className={cn(
                  'flex items-center gap-3 rounded-lg px-3 py-2 text-xs font-medium transition-colors',
                  isActiveVector
                    ? 'bg-navy-800 text-cyan-300 border border-cyan-500/25'
                    : 'text-slate-400 hover:bg-navy-800/60 hover:text-slate-200'
                )}
              >
                <Icon className="h-3.5 w-3.5 shrink-0 text-cyan-400/80" />
                <span>{vector.label}</span>
              </Link>
            );
          })}
        </div>
      </div>

      <div className="space-y-3 pt-6">
        <div className="rounded-xl border border-slate-800/90 bg-navy-950/75 p-3.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-200">Zero-Login Privacy</span>
            <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
              LOCAL ONLY
            </span>
          </div>
          <p className="mt-1.5 leading-relaxed text-slate-400">
            Scan summaries stay inside browser{' '}
            <code className="font-mono text-[11px] text-cyan-300">localStorage</code>; messages,
            OTPs, passwords, and images are never persisted.
          </p>
        </div>

        <Link
          to="/"
          onClick={() => setSidebarOpen(false)}
          className="flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium text-slate-400 transition-colors hover:bg-navy-800/60 hover:text-slate-200"
        >
          <Home className="h-3.5 w-3.5" />
          <span>Back to Landing Page</span>
        </Link>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-cyan-500 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-navy-950"
      >
        Skip to main content
      </a>
      {/* Desktop sidebar */}
      <aside className="hidden lg:block lg:w-64 lg:shrink-0 border-r border-slate-800/80 bg-navy-950/90">
        <div className="sticky top-0 h-screen overflow-y-auto">{sidebarContent}</div>
      </aside>

      {/* Mobile drawer overlay */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setSidebarOpen(false)}
          />
          <aside className="relative z-10 h-full w-72 max-w-[85vw] border-r border-slate-800 bg-navy-950 shadow-2xl overflow-y-auto">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main content shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-navy-950/80 backdrop-blur-lg">
          <div className="flex h-16 items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setSidebarOpen(true)}
                className="inline-flex items-center justify-center rounded-lg border border-slate-800 bg-navy-900 p-2 text-slate-300 hover:text-white lg:hidden"
                aria-label="Open navigation sidebar"
                aria-expanded={sidebarOpen}
              >
                <Menu className="h-5 w-5" />
              </button>
              <div className="min-w-0">
                <h1 className="truncate text-base font-semibold text-white sm:text-lg">
                  {pageHeader.title}
                </h1>
                <p className="hidden truncate text-xs text-slate-400 sm:block">
                  {pageHeader.subtitle}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => void refresh()}
                title={health.message}
                className={cn(
                  'inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium transition-colors',
                  health.status === 'online'
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15'
                    : health.status === 'offline'
                      ? 'border-orange-500/30 bg-orange-500/10 text-orange-300 hover:bg-orange-500/15'
                      : 'border-slate-700 bg-navy-900 text-slate-300'
                )}
              >
                <span
                  className={cn(
                    'h-2 w-2 rounded-full',
                    health.status === 'online'
                      ? 'bg-emerald-400'
                      : health.status === 'offline'
                        ? 'bg-orange-400'
                        : 'bg-cyan-400 animate-pulse'
                  )}
                />
                <span className="hidden sm:inline">
                  {health.status === 'online'
                    ? 'API Connected'
                    : health.status === 'offline'
                      ? 'API Offline'
                      : 'Checking API'}
                </span>
                <Activity className="h-3.5 w-3.5 sm:hidden" />
                <RefreshCw
                  className={cn(
                    'h-3 w-3 opacity-70',
                    health.status === 'checking' && 'animate-spin'
                  )}
                />
              </button>

              <Button size="sm" asChild>
                <Link to="/scanner">
                  <Plus className="h-4 w-4" />
                  <span className="hidden sm:inline">New Scan</span>
                </Link>
              </Button>
            </div>
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className="flex-1 px-4 py-6 sm:px-6 lg:px-8 focus:outline-none">
          <div className="mx-auto max-w-7xl">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
