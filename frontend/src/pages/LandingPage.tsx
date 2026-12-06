import {
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  Eye,
  FileSearch,
  Image,
  Link2,
  Lock,
  Mail,
  MessageSquareWarning,
  ServerCog,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

const SCAN_CAPABILITIES = [
  {
    title: 'Message & SMS Inspection',
    description:
      'Analyze suspicious text messages, WhatsApp lures, and social DMs for urgency coercion, OTP theft, and smishing links.',
    icon: MessageSquareWarning,
    to: '/scanner?mode=message',
    accent: 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10',
  },
  {
    title: 'URL Reputation & Structure',
    description:
      'Verify shortened links, homoglyph lookalike domains, and suspicious query redirects before opening them in your browser.',
    icon: Link2,
    to: '/scanner?mode=url',
    accent: 'text-blue-400 border-blue-500/30 bg-blue-500/10',
  },
  {
    title: 'Email & Sender Screening',
    description:
      'Flag mismatched sender domains, business email compromise (BEC) invoice changes, and urgent credential traps.',
    icon: Mail,
    to: '/scanner?mode=email',
    accent: 'text-indigo-400 border-indigo-500/30 bg-indigo-500/10',
  },
  {
    title: 'Screenshot Threat Analysis',
    description:
      'Upload screenshots of fake virus alerts, crypto giveaway banners, or QR flyers for visual threat context inspection.',
    icon: Image,
    to: '/scanner?mode=screenshot',
    accent: 'text-sky-400 border-sky-500/30 bg-sky-500/10',
  },
];

const WORKFLOW_STEPS = [
  {
    step: '01',
    title: 'Submit Suspicious Artifact',
    description:
      'Paste a message, URL, email snippet, or drop in a screenshot without ever opening risky links.',
  },
  {
    step: '02',
    title: 'Multi-Signal Threat Triage',
    description:
      'Inputs pass schema validation and multi-factor risk analysis across social engineering, domain, and intent signals.',
  },
  {
    step: '03',
    title: 'Understand & Act Safely',
    description:
      'Receive a 0–100 risk score, highlighted evidence, clear explanation, and immediate steps to protect your accounts.',
  },
];

const PRIVACY_GUARDS = [
  {
    title: 'Safe Pre-Click Containment',
    description:
      'Inspect URLs and messages in an isolated interface instead of interacting with live phishing pages.',
    icon: ShieldCheck,
  },
  {
    title: 'Zero Client-Side Secret Exposure',
    description:
      'All AI and threat intelligence API keys remain strictly isolated on the server backend.',
    icon: Lock,
  },
  {
    title: 'Validated Input Boundaries',
    description:
      'Every request passes strict Zod schema validation, Helmet security headers, and API rate limiting.',
    icon: ServerCog,
  },
];

export function LandingPage() {
  return (
    <div>
      {/* Hero Section */}
      <section className="relative overflow-hidden border-b border-slate-800/70 cyber-grid">
        <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 sm:py-24 lg:px-8">
          <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-12">
            <div className="lg:col-span-7 space-y-7">
              <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-1 text-xs font-semibold tracking-wide text-cyan-300">
                <Shield className="h-3.5 w-3.5" />
                <span>SCAMSHIELD AI • DETECT. UNDERSTAND. PROTECT.</span>
              </div>

              <h1 className="text-4xl font-extrabold tracking-tight text-white sm:text-5xl lg:text-[3.4rem] lg:leading-[1.1]">
                Don&apos;t Trust Every Click.{' '}
                <span className="bg-gradient-to-r from-blue-400 via-cyan-300 to-sky-400 bg-clip-text text-transparent">
                  Verify Before You Act.
                </span>
              </h1>

              <p className="max-w-2xl text-base text-slate-300 sm:text-lg leading-relaxed">
                ScamShield AI transforms suspicious messages, lookalike URLs, fraudulent emails,
                and scareware screenshots into clear, actionable risk verdicts before a single click
                compromises your identity or funds.
              </p>

              <div className="flex flex-wrap items-center gap-4">
                <Button size="lg" asChild>
                  <Link to="/scanner">
                    Start Scanning
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                </Button>
                <Button variant="outline" size="lg" asChild>
                  <Link to="/dashboard">Open Local Dashboard</Link>
                </Button>
              </div>

              <div className="grid grid-cols-3 gap-4 border-t border-slate-800/80 pt-6 max-w-lg">
                <div>
                  <p className="font-mono text-xl font-bold text-white">5 Modes</p>
                  <p className="text-xs text-slate-400">Message, URL, Email, Image, Combined</p>
                </div>
                <div>
                  <p className="font-mono text-xl font-bold text-cyan-400">0–100</p>
                  <p className="text-xs text-slate-400">Explainable Risk Score</p>
                </div>
                <div>
                  <p className="font-mono text-xl font-bold text-emerald-400">Zero Login</p>
                  <p className="text-xs text-slate-400">Browser-Local History</p>
                </div>
              </div>
            </div>

            {/* Interactive Threat Telemetry Preview Card */}
            <div className="lg:col-span-5">
              <div className="glass-panel rounded-2xl p-6 space-y-5 border-cyan-500/20">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="h-2.5 w-2.5 rounded-full bg-red-500" />
                    <span className="font-mono text-xs font-medium text-slate-300">
                      PREVIEW REPORT • SCN-2026-0842
                    </span>
                  </div>
                  <Badge variant="destructive">
                    <AlertOctagon className="h-3 w-3" />
                    Critical (94)
                  </Badge>
                </div>

                <div className="rounded-xl border border-slate-800 bg-navy-950/85 p-4 space-y-2">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Intercepted SMS Artifact
                  </p>
                  <p className="font-mono text-xs text-slate-200 leading-relaxed">
                    &ldquo;URGENT: Your debit card is suspended. Confirm PIN &amp; SSN within 2
                    hours at{' '}
                    <span className="text-red-400 underline decoration-red-500/50">
                      http://chase-verify-auth.top/unlock
                    </span>
                    &rdquo;
                  </p>
                </div>

                <div className="space-y-2.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-400">Threat Classification</span>
                    <span className="font-semibold text-white">Banking Credential Smishing</span>
                  </div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-400">Confidence Level</span>
                    <span className="font-mono font-semibold text-cyan-300">96% (Demo)</span>
                  </div>
                </div>

                <div className="space-y-2 border-t border-slate-800/80 pt-4">
                  <p className="text-xs font-semibold text-slate-300">Detected Signals</p>
                  <div className="space-y-1.5 text-xs text-slate-300">
                    <div className="flex items-center gap-2">
                      <span className="h-1.5 w-1.5 rounded-full bg-red-400" />
                      <span>Artificial 2-hour suspension urgency</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="h-1.5 w-1.5 rounded-full bg-red-400" />
                      <span>Unverified lookalike .top domain over HTTP</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="h-1.5 w-1.5 rounded-full bg-orange-400" />
                      <span>Solicitation of card PIN and SSN credentials</span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-200">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                    <span>Recommended: Do not click; verify via card back number.</span>
                  </div>
                  <Link
                    to="/results/SCN-2026-0842"
                    className="ml-2 shrink-0 font-semibold text-cyan-300 hover:underline"
                  >
                    Inspect
                  </Link>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Feature Overview */}
      <section id="features" className="mx-auto max-w-7xl px-4 py-16 sm:px-6 sm:py-20 lg:px-8">
        <div className="max-w-2xl space-y-3">
          <Badge>Multi-Vector Detection</Badge>
          <h2 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Four specialized scanners unified in one defensive workspace
          </h2>
          <p className="text-sm sm:text-base text-slate-400">
            Digital scams jump across SMS, email, web links, and screenshots. ScamShield AI
            provides dedicated inspection modes tailored to each threat vector.
          </p>
        </div>

        <div className="mt-10 grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
          {SCAN_CAPABILITIES.map((feature) => {
            const Icon = feature.icon;
            return (
              <Card key={feature.title} className="glass-card-hover flex flex-col justify-between">
                <CardHeader>
                  <div
                    className={`mb-3 inline-flex h-11 w-11 items-center justify-center rounded-xl border ${feature.accent}`}
                  >
                    <Icon className="h-5 w-5" />
                  </div>
                  <CardTitle className="text-base">{feature.title}</CardTitle>
                  <CardDescription className="pt-1 leading-relaxed">
                    {feature.description}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <Link
                    to={feature.to}
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-400 hover:text-cyan-300"
                  >
                    <span>Open Scanner</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </CardContent>
              </Card>
            );
          })}
        </div>
      </section>

      {/* How It Works */}
      <section
        id="how-it-works"
        className="border-y border-slate-800/80 bg-navy-900/35"
      >
        <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 sm:py-20 lg:px-8">
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
            <div className="max-w-2xl space-y-3">
              <Badge>Workflow</Badge>
              <h2 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
                How ScamShield AI works
              </h2>
              <p className="text-sm sm:text-base text-slate-400">
                Built around transparent risk intelligence—not opaque black-box verdicts.
              </p>
            </div>
            <Button variant="outline" asChild>
              <Link to="/results">
                <FileSearch className="h-4 w-4" />
                View Sample Report
              </Link>
            </Button>
          </div>

          <div className="mt-10 grid grid-cols-1 gap-6 md:grid-cols-3">
            {WORKFLOW_STEPS.map((item) => (
              <div
                key={item.step}
                className="rounded-xl border border-slate-800/80 bg-navy-950/75 p-6 space-y-3"
              >
                <span className="inline-flex rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono text-xs font-bold text-cyan-300">
                  STEP {item.step}
                </span>
                <h3 className="text-lg font-semibold text-white">{item.title}</h3>
                <p className="text-sm text-slate-400 leading-relaxed">{item.description}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Privacy & Security */}
      <section id="security" className="mx-auto max-w-7xl px-4 py-16 sm:px-6 sm:py-20 lg:px-8">
        <div className="glass-panel rounded-2xl p-6 sm:p-10">
          <div className="grid grid-cols-1 gap-10 lg:grid-cols-12 lg:items-center">
            <div className="lg:col-span-5 space-y-4">
              <Badge variant="safe">
                <Eye className="h-3 w-3" />
                Privacy & Security Architecture
              </Badge>
              <h2 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
                Engineered with strict defensive boundaries
              </h2>
              <p className="text-sm sm:text-base text-slate-300 leading-relaxed">
                Security tools must never become attack surfaces themselves. ScamShield AI isolates
                API credentials server-side, enforces strict payload validation, and keeps all
                saved scan history sanitized and client-contained with zero user accounts.
              </p>
              <div className="flex flex-wrap gap-3">
                <Button asChild>
                  <Link to="/scanner">
                    Launch Universal Scanner
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                </Button>
                <Button variant="outline" asChild>
                  <Link to="/privacy">Privacy Center</Link>
                </Button>
              </div>
            </div>

            <div className="lg:col-span-7 grid grid-cols-1 gap-4">
              {PRIVACY_GUARDS.map((guard) => {
                const Icon = guard.icon;
                return (
                  <div
                    key={guard.title}
                    className="flex items-start gap-4 rounded-xl border border-slate-800/90 bg-navy-950/80 p-4"
                  >
                    <div className="rounded-lg border border-blue-500/30 bg-blue-500/10 p-2.5 text-cyan-300 shrink-0">
                      <Icon className="h-5 w-5" />
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-white">{guard.title}</h3>
                      <p className="mt-1 text-xs sm:text-sm text-slate-400 leading-relaxed">
                        {guard.description}
                      </p>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
