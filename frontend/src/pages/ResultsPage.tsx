import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  FileText,
  Lightbulb,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { DemoDataBanner } from '@/components/DemoDataBanner';
import { RiskBadge } from '@/components/RiskBadge';
import { RiskGauge } from '@/components/RiskGauge';
import { ScanTypeBadge } from '@/components/ScanTypeBadge';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Progress } from '@/components/ui/progress';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useScanStore } from '@/hooks/useScanStore';
import { cn } from '@/utils/cn';
import { formatDateTime } from '@/utils/formatters';
import { RISK_CATEGORY_STYLES, SEVERITY_STYLES, STATUS_STYLES } from '@/utils/riskStyles';

export function ResultsPage() {
  const { scanId } = useParams<{ scanId?: string }>();
  const navigate = useNavigate();
  const { scans, latestScan, getScanById } = useScanStore();

  const resolvedScan = scanId ? getScanById(scanId) : latestScan;
  const isMissingRequestedId = Boolean(scanId && !resolvedScan);
  const report = resolvedScan ?? latestScan;
  const categoryStyle = RISK_CATEGORY_STYLES[report.riskCategory];

  return (
    <div className="space-y-6">
      <DemoDataBanner context="Demonstration Results Interface: Risk scores, threat indicators, evidence highlights, and guidance shown below are mock Phase 1 outputs." />

      {isMissingRequestedId && (
        <Alert variant="warning">
          <AlertTriangle className="h-4 w-4" />
          <AlertTitle>Scan ID Not Found in Current Session</AlertTitle>
          <AlertDescription>
            Could not locate <span className="font-mono font-semibold">{scanId}</span>. Showing the
            most recent demonstration report instead.
          </AlertDescription>
        </Alert>
      )}

      {/* Top Toolbar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" asChild>
            <Link to="/history">
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to History
            </Link>
          </Button>
          <Button size="sm" asChild>
            <Link to="/scanner">
              <ScanSearch className="h-3.5 w-3.5" />
              New Scan
            </Link>
          </Button>
        </div>

        <div className="flex items-center gap-2.5 w-full sm:w-auto">
          <span className="text-xs font-medium text-slate-400 shrink-0">Demo Report:</span>
          <Select
            value={report.id}
            onValueChange={(nextId) => navigate(`/results/${nextId}`)}
          >
            <SelectTrigger className="w-full sm:w-[270px]">
              <SelectValue placeholder="Switch demonstration scan" />
            </SelectTrigger>
            <SelectContent>
              {scans.map((item) => (
                <SelectItem key={item.id} value={item.id}>
                  <span className="font-mono text-xs">{item.id}</span> • {item.riskCategory} (
                  {item.riskScore})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {/* Primary Summary Card: Risk Score, Category, Threat Type, Confidence */}
      <Card className={cn('overflow-hidden', categoryStyle.borderClass)}>
        <CardContent className="p-6">
          <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-center">
            <div className="flex flex-col items-center justify-center lg:col-span-3">
              <RiskGauge score={report.riskScore} category={report.riskCategory} />
              <span className="mt-2 rounded-full border border-slate-700 bg-navy-950/80 px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
                DEMO SCORE
              </span>
            </div>

            <div className="space-y-5 lg:col-span-9">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="font-mono text-sm font-semibold text-cyan-300">
                    {report.id}
                  </span>
                  <ScanTypeBadge mode={report.mode} />
                  <RiskBadge category={report.riskCategory} />
                  <span
                    className={cn(
                      'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium',
                      STATUS_STYLES[report.status]
                    )}
                  >
                    {report.status}
                  </span>
                </div>
                <span className="text-xs text-slate-400">
                  Inspected {formatDateTime(report.submittedAt)}
                </span>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="rounded-xl border border-slate-800/80 bg-navy-950/75 p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Threat Type
                  </p>
                  <p className="mt-1.5 text-sm font-semibold text-white">{report.threatType}</p>
                </div>

                <div className="rounded-xl border border-slate-800/80 bg-navy-950/75 p-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Risk Category
                  </p>
                  <p className={cn('mt-1.5 text-sm font-bold', categoryStyle.textClass)}>
                    {report.riskCategory} ({report.riskScore}/100)
                  </p>
                </div>

                <div className="rounded-xl border border-slate-800/80 bg-navy-950/75 p-4">
                  <div className="flex items-center justify-between">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Confidence
                    </p>
                    <span className="font-mono text-sm font-bold text-cyan-300 tabular-nums">
                      {report.confidence}%
                    </span>
                  </div>
                  <Progress value={report.confidence} className="mt-2.5" />
                </div>
              </div>

              <div className="rounded-xl border border-slate-800/80 bg-navy-950/80 p-4">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Submitted Artifact Preview
                </p>
                <p className="mt-1.5 break-all font-mono text-xs sm:text-sm text-slate-200">
                  {report.targetPreview}
                </p>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Indicators & Evidence */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-cyan-400" />
              <CardTitle>Threat Indicators</CardTitle>
            </div>
            <CardDescription>
              Signals evaluated during inspection ({report.indicators.length} checks)
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {report.indicators.map((indicator) => (
              <div
                key={indicator.id}
                className="rounded-xl border border-slate-800/85 bg-navy-950/70 p-4 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold text-white">{indicator.label}</h4>
                  <div className="flex items-center gap-2">
                    <span
                      className={cn(
                        'rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase',
                        SEVERITY_STYLES[indicator.severity]
                      )}
                    >
                      {indicator.severity}
                    </span>
                    <Badge variant={indicator.status === 'Passed' ? 'safe' : 'outline'}>
                      {indicator.status}
                    </Badge>
                  </div>
                </div>
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  {indicator.summary}
                </p>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader>
            <div className="flex items-center gap-2">
              <FileText className="h-5 w-5 text-cyan-400" />
              <CardTitle>Extracted Evidence</CardTitle>
            </div>
            <CardDescription>
              Tokens, domains, and artifact metadata surfaced safely as plain text
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {report.evidence.map((item) => (
              <div
                key={item.id}
                className={cn(
                  'rounded-xl border p-3.5',
                  item.highlight
                    ? 'border-red-500/35 bg-red-500/[0.06]'
                    : 'border-slate-800/85 bg-navy-950/70'
                )}
              >
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  {item.label}
                </p>
                <p
                  className={cn(
                    'mt-1 break-all font-mono text-xs sm:text-sm',
                    item.highlight ? 'text-red-200' : 'text-slate-200'
                  )}
                >
                  {item.value}
                </p>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Explanation & Recommendations */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-6">
          <CardHeader>
            <div className="flex items-center gap-2">
              <Lightbulb className="h-5 w-5 text-cyan-400" />
              <CardTitle>Explanation</CardTitle>
            </div>
            <CardDescription>Why this artifact received its demonstration verdict</CardDescription>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-slate-200 leading-relaxed">{report.explanation}</p>
          </CardContent>
        </Card>

        <Card className="lg:col-span-6">
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
              <CardTitle>Recommended Actions</CardTitle>
            </div>
            <CardDescription>Immediate protective steps before proceeding</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="space-y-3">
              {report.recommendations.map((step, index) => (
                <li
                  key={step}
                  className="flex items-start gap-3 rounded-lg border border-slate-800/80 bg-navy-950/65 p-3 text-sm text-slate-200"
                >
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>
                    <span className="font-mono text-xs text-slate-400 mr-1.5">
                      0{index + 1}.
                    </span>
                    {step}
                  </span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
