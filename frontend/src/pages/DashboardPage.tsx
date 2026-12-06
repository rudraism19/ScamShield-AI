import {
  Activity,
  AlertOctagon,
  ArrowRight,
  HardDrive,
  Image,
  Layers,
  Link2,
  Mail,
  MessageSquareWarning,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { RiskBadge } from '@/components/RiskBadge';
import { ScanTypeBadge } from '@/components/ScanTypeBadge';
import { RiskDistributionChart } from '@/components/dashboard/RiskDistributionChart';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useScanStore } from '@/hooks/useScanStore';
import { formatShortDate } from '@/utils/formatters';
import { VERIFICATION_STATUS_META } from '@/utils/riskStyles';

const QUICK_ACTIONS = [
  {
    title: 'Scan Message',
    subtitle: 'SMS, WhatsApp, or DM lure',
    mode: 'message',
    icon: MessageSquareWarning,
    accent: 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10',
  },
  {
    title: 'Scan URL',
    subtitle: 'Verify unfamiliar web link',
    mode: 'url',
    icon: Link2,
    accent: 'text-blue-400 border-blue-500/30 bg-blue-500/10',
  },
  {
    title: 'Scan Email',
    subtitle: 'Check sender & invoice fraud',
    mode: 'email',
    icon: Mail,
    accent: 'text-indigo-400 border-indigo-500/30 bg-indigo-500/10',
  },
  {
    title: 'Scan Screenshot',
    subtitle: 'Inspect popup or QR image',
    mode: 'screenshot',
    icon: Image,
    accent: 'text-sky-400 border-sky-500/30 bg-sky-500/10',
  },
  {
    title: 'Combined Scan',
    subtitle: 'Correlate message + URL + email',
    mode: 'combined',
    icon: Layers,
    accent: 'text-teal-400 border-teal-500/30 bg-teal-500/10',
  },
];

export function DashboardPage() {
  const { historyRecords, summary } = useScanStore();
  const recentActivity = historyRecords.slice(0, 5);

  const kpiCards = [
    {
      label: 'Total Scans',
      value: summary.totalScans,
      hint: 'Browser-local scans stored in this browser',
      icon: Activity,
      accent: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/25',
    },
    {
      label: 'Confirmed Threats',
      value: summary.confirmedThreats,
      hint: 'Verified threat-feed matches (VERIFIED_THREAT)',
      icon: ShieldAlert,
      accent: 'text-red-400 bg-red-500/10 border-red-500/25',
    },
    {
      label: 'High-Risk Scans',
      value: summary.highRiskScans,
      hint: 'HIGH or CRITICAL verdicts (risk score 50+)',
      icon: AlertOctagon,
      accent: 'text-orange-400 bg-orange-500/10 border-orange-500/25',
    },
    {
      label: 'Avg. Risk Score',
      value: summary.totalScans > 0 ? `${summary.averageRiskScore}/100` : '0/100',
      hint:
        summary.totalScans > 0
          ? `${summary.suspiciousUnverified} unverified suspicious scan(s)`
          : 'Run a scan to calculate browser-local mean score',
      icon: ShieldCheck,
      accent: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25',
    },
  ];

  return (
    <div className="space-y-6">
      <div
        role="note"
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/25 bg-cyan-500/[0.06] px-4 py-3 text-xs sm:text-sm text-slate-200"
      >
        <div className="flex items-start gap-3">
          <HardDrive className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
          <div className="leading-relaxed">
            <span className="font-semibold text-cyan-300">Browser-Local Analytics</span>
            <span className="mx-1.5 text-slate-500">•</span>
            <span>
              All metrics and charts below reflect only scans stored in this browser&apos;s{' '}
              <code className="font-mono text-xs text-cyan-200">localStorage</code> — zero
              login, zero cloud tracking, and zero mock numbers.
            </span>
          </div>
        </div>
        <Button variant="outline" size="sm" asChild className="shrink-0">
          <Link to="/privacy">Privacy Center</Link>
        </Button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpiCards.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <Card key={kpi.label}>
              <CardContent className="p-5">
                <div className="flex items-start justify-between gap-3">
                  <div className="space-y-1">
                    <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                      {kpi.label}
                    </p>
                    <p className="font-mono text-3xl font-bold text-white tabular-nums">
                      {kpi.value}
                    </p>
                  </div>
                  <div className={`rounded-xl border p-2.5 ${kpi.accent}`}>
                    <Icon className="h-5 w-5" />
                  </div>
                </div>
                <p className="mt-3 text-xs text-slate-400">{kpi.hint}</p>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {/* Quick Scan Actions */}
      <Card>
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Quick Scan Actions</CardTitle>
              <CardDescription className="mt-1">
                Launch directly into any of the five threat inspection modes
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" asChild>
              <Link to="/scanner">
                Open Universal Scanner
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
            {QUICK_ACTIONS.map((action) => {
              const Icon = action.icon;
              return (
                <Link
                  key={action.mode}
                  to={`/scanner?mode=${action.mode}`}
                  className="group flex items-center gap-3.5 rounded-xl border border-slate-800/80 bg-navy-950/70 p-4 transition-all hover:border-cyan-500/40 hover:bg-navy-850/90"
                >
                  <div className={`rounded-lg border p-2.5 shrink-0 ${action.accent}`}>
                    <Icon className="h-5 w-5" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-semibold text-white group-hover:text-cyan-300 transition-colors">
                      {action.title}
                    </p>
                    <p className="text-xs text-slate-400 leading-snug">{action.subtitle}</p>
                  </div>
                  <ArrowRight className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-cyan-300" />
                </Link>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* Analytics Charts strictly from localStorage records */}
      <RiskDistributionChart
        distribution={summary.riskDistribution}
        scanTypeDistribution={summary.scanTypeDistribution}
      />

      {/* Recent Activity */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Recent Activity (Browser-Local)</CardTitle>
              <CardDescription className="mt-1">
                Sanitized scan summaries stored in your browser — raw messages and OTPs are never saved
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" asChild>
              <Link to="/history">Manage Local History</Link>
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {recentActivity.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 bg-navy-950/60 py-10 px-4 text-center">
              <ScanSearch className="mx-auto h-9 w-9 text-cyan-400/70" />
              <h3 className="mt-3 text-base font-semibold text-white">
                Your local security workspace is empty
              </h3>
              <p className="mx-auto mt-1.5 max-w-lg text-xs sm:text-sm text-slate-400">
                ScamShield AI operates with zero login and no pre-seeded fake telemetry. Scan a
                suspicious message, URL, email, or screenshot to generate your first browser-local
                risk report.
              </p>
              <div className="mt-5 flex flex-wrap justify-center gap-3">
                <Button size="sm" asChild>
                  <Link to="/scanner">
                    Start First Scan
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </Button>
                <Button variant="outline" size="sm" asChild>
                  <Link to="/community-report">Report Suspicious URL</Link>
                </Button>
              </div>
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {recentActivity.map((record) => {
                const verifMeta = VERIFICATION_STATUS_META[record.verificationStatus];
                return (
                  <Link
                    key={record.scanId}
                    to={`/results/${record.scanId}`}
                    className="flex flex-col gap-3 py-3.5 px-2 -mx-2 rounded-lg transition-colors hover:bg-navy-800/45 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-cyan-300">
                          {record.scanId}
                        </span>
                        <ScanTypeBadge mode={record.mode} />
                        <span
                          className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${verifMeta.badgeClass}`}
                        >
                          {verifMeta.label}
                        </span>
                        <span className="text-xs text-slate-500">
                          {formatShortDate(record.analyzedAt)}
                        </span>
                      </div>
                      <p className="truncate text-sm text-slate-200">
                        {record.redactedTargetLabel}
                      </p>
                      {record.categories.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {record.categories.slice(0, 3).map((cat) => (
                            <Badge key={cat} variant="secondary" className="text-[10px]">
                              {cat}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="flex items-center justify-between gap-3 sm:justify-end shrink-0">
                      <RiskBadge riskLevel={record.riskLevel} score={record.riskScore} />
                      <ArrowRight className="h-4 w-4 text-slate-500" />
                    </div>
                  </Link>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
