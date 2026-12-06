import { useState } from 'react';
import { ArrowRight, Menu, ShieldCheck, X } from 'lucide-react';
import { Link, Outlet } from 'react-router-dom';
import { BrandLogo } from '@/components/BrandLogo';
import { Button } from '@/components/ui/button';

export function PublicLayout() {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <div className="min-h-screen flex flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-cyan-500 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-navy-950"
      >
        Skip to main content
      </a>
      <header className="sticky top-0 z-40 border-b border-slate-800/75 bg-navy-950/80 backdrop-blur-lg">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <Link to="/" aria-label="ScamShield AI Home">
            <BrandLogo size="sm" />
          </Link>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
            <a href="#features" className="transition-colors hover:text-cyan-300">
              Features
            </a>
            <a href="#how-it-works" className="transition-colors hover:text-cyan-300">
              How It Works
            </a>
            <a href="#security" className="transition-colors hover:text-cyan-300">
              Privacy & Security
            </a>
            <Link to="/dashboard" className="transition-colors hover:text-cyan-300">
              Workspace
            </Link>
          </nav>

          <div className="hidden md:flex items-center gap-3">
            <Button variant="outline" size="sm" asChild>
              <Link to="/dashboard">Open Dashboard</Link>
            </Button>
            <Button size="sm" asChild>
              <Link to="/scanner">
                Start Scanning
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </Button>
          </div>

          <button
            type="button"
            className="inline-flex items-center justify-center rounded-lg border border-slate-800 bg-navy-900 p-2 text-slate-300 hover:text-white md:hidden"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            onClick={() => setMobileMenuOpen((open) => !open)}
          >
            {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>

        {mobileMenuOpen && (
          <div className="border-t border-slate-800/80 bg-navy-900/95 px-4 py-4 md:hidden">
            <nav className="flex flex-col space-y-3 text-sm font-medium text-slate-200">
              <a
                href="#features"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-lg px-3 py-2 hover:bg-navy-800"
              >
                Features
              </a>
              <a
                href="#how-it-works"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-lg px-3 py-2 hover:bg-navy-800"
              >
                How It Works
              </a>
              <a
                href="#security"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-lg px-3 py-2 hover:bg-navy-800"
              >
                Privacy & Security
              </a>
              <Link
                to="/dashboard"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-lg px-3 py-2 hover:bg-navy-800"
              >
                Dashboard Workspace
              </Link>
              <div className="pt-2 flex flex-col gap-2">
                <Button asChild onClick={() => setMobileMenuOpen(false)}>
                  <Link to="/scanner">Start Scanning</Link>
                </Button>
              </div>
            </nav>
          </div>
        )}
      </header>

      <main id="main-content" tabIndex={-1} className="flex-1 focus:outline-none">
        <Outlet />
      </main>

      <footer className="border-t border-slate-800/80 bg-navy-950/90">
        <div className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8">
          <div className="grid grid-cols-1 gap-8 md:grid-cols-4">
            <div className="md:col-span-2 space-y-3">
              <BrandLogo showTagline />
              <p className="max-w-md text-sm text-slate-400 leading-relaxed">
                Cybersecurity threat verification platform engineered to help individuals and
                security-conscious teams inspect suspicious messages, URLs, emails, and screenshots
                before taking irreversible action.
              </p>
              <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/25 bg-cyan-500/10 px-3 py-1 text-xs text-cyan-300">
                <ShieldCheck className="h-3.5 w-3.5" />
                Zero-Login Privacy-First Threat Analysis
              </div>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Platform
              </h4>
              <ul className="mt-3 space-y-2.5 text-sm text-slate-400">
                <li>
                  <Link to="/dashboard" className="hover:text-cyan-300 transition-colors">
                    Local Dashboard
                  </Link>
                </li>
                <li>
                  <Link to="/scanner" className="hover:text-cyan-300 transition-colors">
                    Universal Scanner
                  </Link>
                </li>
                <li>
                  <Link to="/history" className="hover:text-cyan-300 transition-colors">
                    Local Scan History
                  </Link>
                </li>
                <li>
                  <Link to="/community-report" className="hover:text-cyan-300 transition-colors">
                    Report URL (Unverified)
                  </Link>
                </li>
                <li>
                  <Link to="/privacy" className="hover:text-cyan-300 transition-colors">
                    Privacy Center
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Scan Vectors
              </h4>
              <ul className="mt-3 space-y-2.5 text-sm text-slate-400">
                <li>
                  <Link to="/scanner?mode=message" className="hover:text-cyan-300 transition-colors">
                    Message & SMS Check
                  </Link>
                </li>
                <li>
                  <Link to="/scanner?mode=url" className="hover:text-cyan-300 transition-colors">
                    URL Reputation Check
                  </Link>
                </li>
                <li>
                  <Link to="/scanner?mode=email" className="hover:text-cyan-300 transition-colors">
                    Email & Header Screening
                  </Link>
                </li>
                <li>
                  <Link to="/scanner?mode=screenshot" className="hover:text-cyan-300 transition-colors">
                    Screenshot Verification
                  </Link>
                </li>
              </ul>
            </div>
          </div>

          <div className="mt-8 flex flex-col items-start justify-between gap-3 border-t border-slate-800/80 pt-6 text-xs text-slate-500 sm:flex-row sm:items-center">
            <p>© {new Date().getFullYear()} ScamShield AI. Detect. Understand. Protect.</p>
            <p>Zero-Login Privacy Architecture • Browser-local persistence enabled</p>
          </div>
        </div>
      </footer>
    </div>
  );
}
