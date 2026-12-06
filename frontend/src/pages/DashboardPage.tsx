import {
  Activity,
  AlertOctagon,
  ArrowRight,
  Image,
  Link2,
  Mail,
  MessageSquareWarning,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { DemoDataBanner } from '@/components/DemoDataBanner';
import { RiskBadge } from '@/components/RiskBadge';
import { ScanTypeBadge } from '@/components/ScanTypeBadge';
import { RiskDistributionChart } from '@/components/dashboard/RiskDistributionChart';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useScanStore } from '@/hooks/useScanStore';
import { formatShortDate } from '@/utils/formatters';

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
];

export function DashboardPage() {
  const { scans, summary } = useScanStore();
  const recentActivity = scans.slice(0, 5);

  const kpiCards = [
    {
      label: 'Total Scans',
      value: summary.totalScans,
      hint: 'Mock cumulative baseline + session',
      icon: Activity,
      accent: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/25',
    },
    {
      label: 'Threats Detected',
      value: summary.threatsDetected,
      hint: 'Warning, High Risk & Critical verdicts',
      icon: ShieldAlert,
      accent: 'text-orange-400 bg-orange-500/10 border-orange-500/25',
    },
    {
      label: 'High-Risk Scans',
      value: summary.highRiskScans,
      hint: 'Risk score 60+ requiring immediate block',
      icon: AlertOctagon,
      accent: 'text-red-400 bg-red-500/10 border-red-500/25',
    },
    {
      label: 'Avg. Confidence',
      value: `${summary.averageConfidence}%`,
      hint: 'Mock scoring certainty across recent items',
      icon: ShieldCheck,
      accent: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25',
    },
  ];

  return (
    <div className="space-y-6">
      <DemoDataBanner context="Dashboard metrics, charts, and recent activity remain clearly labelled Phase 1 mock data until Phase 4 database persistence. Use Universal Scanner for live Phase 2 inspection." />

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
                Launch directly into any of the four inspection modes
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
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 2xl:grid-cols-4">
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

      {/* Analytics Charts */}
      <RiskDistributionChart
        distribution={summary.riskDistribution}
        weeklyTrend={summary.weeklyTrend}
      />

      {/* Recent Activity */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Recent Activity</CardTitle>
              <CardDescription className="mt-1">
                Latest inspected artifacts (click any item to open its full analysis report)
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" asChild>
              <Link to="/history">View All History</Link>
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <div className="divide-y divide-slate-800/70">
            {recentActivity.map((scan) => (
              <Link
                key={scan.id}
                to={`/results/${scan.id}`}
                className="flex flex-col gap-3 py-3.5 px-2 -mx-2 rounded-lg transition-colors hover:bg-navy-800/45 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-cyan-300">
                      {scan.id}
                    </span>
                    <ScanTypeBadge mode={scan.mode} />
                    <span className="text-xs text-slate-500">
                      {formatShortDate(scan.submittedAt)}
                    </span>
                  </div>
                  <p className="truncate text-sm text-slate-200">{scan.targetPreview}</p>
                </div>

                <div className="flex items-center justify-between gap-3 sm:justify-end shrink-0">
                  <RiskBadge category={scan.riskCategory} score={scan.riskScore} />
                  <ArrowRight className="h-4 w-4 text-slate-500" />
                </div>
              </Link>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
