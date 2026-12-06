import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Cpu,
  FileText,
  Globe,
  HelpCircle,
  Info,
  Languages,
  Lightbulb,
  MailCheck,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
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
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useScanStore } from '@/hooks/useScanStore';
import type { LiveAnalysisReport, ScanResult, SourceStatusEntry } from '@/types/scan.types';
import { cn } from '@/utils/cn';
import { formatDateTime } from '@/utils/formatters';
import {
  FINDING_STATUS_META,
  RISK_CATEGORY_STYLES,
  RISK_LEVEL_STYLES,
  SEVERITY_STYLES,
  STATUS_STYLES,
  VERIFICATION_STATUS_META,
} from '@/utils/riskStyles';

function getProviderBadgeVariant(
  status: string
): 'safe' | 'destructive' | 'warning' | 'secondary' | 'default' {
  switch (status) {
    case 'completed':
    case 'no_match':
      return 'safe';
    case 'matched':
      return 'destructive';
    case 'pending':
    case 'rate_limited':
    case 'timeout':
    case 'unavailable':
    case 'error':
      return 'warning';
    default:
      return 'secondary';
  }
}

const SOURCE_DISPLAY_NAMES: Record<keyof LiveAnalysisReport['sourceStatuses'], string> = {
  deterministic: 'Deterministic Rules',
  gemini: 'Google Gemini AI',
  safeBrowsing: 'Safe Browsing v5',
  virusTotal: 'VirusTotal v3',
  urlHaus: 'URLhaus',
  phishTank: 'PhishTank',
};

function LiveRiskReportView({ report }: { report: LiveAnalysisReport }) {
  const riskStyle = RISK_LEVEL_STYLES[report.riskLevel];
  const verifMeta = VERIFICATION_STATUS_META[report.verificationStatus];
  const sourceEntries = Object.entries(report.sourceStatuses) as Array<
    [keyof LiveAnalysisReport['sourceStatuses'], SourceStatusEntry]
  >;

  return (
    <div className="space-y-6">
      <div
        role="note"
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-blue-500/30 bg-blue-500/[0.08] px-4 py-3 text-xs sm:text-sm text-slate-200"
      >
        <div className="flex items-start gap-3">
          <Cpu className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
          <div className="leading-relaxed">
            <span className="font-semibold text-cyan-300">Phase 3 Intelligent Risk Engine</span>
            <span className="mx-1.5 text-slate-500">•</span>
            <span>
              Evidence-based deterministic scoring and explainable multi-source verification.
            </span>
          </div>
        </div>
        <Badge variant="default" className="shrink-0">
          <Languages className="h-3 w-3" />
          {report.language === 'hi' ? 'हिन्दी (Hindi)' : 'English'}
        </Badge>
      </div>

      {/* 1, 2, 3, 4: Prominent Risk Score, Risk Level, Confidence, Threat Categories, Verification Status */}
      <Card className={cn('overflow-hidden', riskStyle.borderClass)}>
        <CardContent className="p-6">
          <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-center">
            <div className="flex flex-col items-center justify-center lg:col-span-3 space-y-2">
              <RiskGauge score={report.riskScore} riskLevel={report.riskLevel} />
              <span
                className={cn(
                  'inline-flex items-center rounded-full border px-3 py-0.5 text-xs font-bold tracking-wide',
                  riskStyle.badgeClass
                )}
              >
                {report.riskLevel} RISK
              </span>
              <p className="text-center text-[11px] text-slate-400">
                Not a probability of fraud
              </p>
            </div>

            <div className="space-y-5 lg:col-span-9">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="font-mono text-sm font-semibold text-cyan-300">
                    {report.scanId}
                  </span>
                  <ScanTypeBadge mode={report.mode} />
                  <span
                    className={cn(
                      'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold',
                      verifMeta.badgeClass
                    )}
                  >
                    {verifMeta.label}
                  </span>
                </div>
                <span className="text-xs text-slate-400">
                  Analyzed {formatDateTime(report.analyzedAt)}
                </span>
              </div>

              {/* Threat Categories & Confidence Indicator */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-xl border border-slate-800/80 bg-navy-950/75 p-4 space-y-2">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Threat Categories
                  </p>
                  {report.categories.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {report.categories.map((cat) => (
                        <Badge key={cat} variant="warning">
                          {cat}
                        </Badge>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-emerald-300 font-medium">
                      No threat category matched
                    </p>
                  )}
                </div>

                <div className="rounded-xl border border-slate-800/80 bg-navy-950/75 p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Confidence Assessment
                    </p>
                    <Badge
                      variant={
                        report.confidence.level === 'HIGH'
                          ? 'safe'
                          : report.confidence.level === 'MODERATE'
                            ? 'warning'
                            : 'secondary'
                      }
                    >
                      {report.confidence.level} CONFIDENCE
                    </Badge>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {report.confidence.explanation}
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800/80 bg-navy-950/80 p-4 space-y-1.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Analyzed Target
                </p>
                <p className="break-all font-mono text-xs sm:text-sm text-slate-200">
                  {report.targetPreview}
                </p>
                <p className="pt-1 text-xs sm:text-sm text-slate-300">{report.summary}</p>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Score Breakdown & Methodology */}
      {report.scoreBreakdown.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Info className="h-5 w-5 text-cyan-400" />
                <CardTitle>Deterministic Risk Score Breakdown</CardTitle>
              </div>
              <span className="font-mono text-xs font-bold text-slate-300">
                Total: {report.riskScore} / 100
              </span>
            </div>
            <CardDescription>{report.scoringMethodologyNote}</CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {report.scoreBreakdown.map((item) => (
              <div
                key={item.bucket}
                className="rounded-xl border border-slate-800/85 bg-navy-950/75 p-4 space-y-2"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-white">{item.label}</span>
                  <span className="font-mono font-bold text-cyan-300 tabular-nums">
                    +{item.points} / {item.maxWeight} max
                  </span>
                </div>
                <Progress
                  value={(item.points / item.maxWeight) * 100}
                  className="h-1.5"
                />
                <p className="text-[11px] text-slate-400">
                  Signals: {item.matchedIndicators.join(', ')}
                </p>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {/* 9. Source Verification Status */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-2">
            <Sparkles className="h-5 w-5 text-cyan-400" />
            <CardTitle>Source Verification Status</CardTitle>
          </div>
          <CardDescription>
            Transparent status of every applicable verification source (unavailable sources never
            inflate safety)
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
            {sourceEntries.map(([key, entry]) => (
              <div
                key={key}
                className="rounded-xl border border-slate-800/85 bg-navy-950/75 p-4 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-white">
                    {SOURCE_DISPLAY_NAMES[key]}
                  </span>
                  <Badge variant={getProviderBadgeVariant(entry.status)}>
                    {entry.status.replace(/_/g, ' ')}
                  </Badge>
                </div>
                {entry.model && (
                  <p className="font-mono text-[11px] text-slate-400">Model: {entry.model}</p>
                )}
                <p className="text-xs text-slate-300 leading-relaxed">{entry.message}</p>
                {entry.threats && entry.threats.length > 0 && (
                  <p className="font-mono text-xs text-red-300">
                    Threats: {entry.threats.join(', ')}
                  </p>
                )}
                {entry.stats && (
                  <p className="font-mono text-[11px] text-slate-300">
                    Malicious: {entry.stats.malicious} • Suspicious: {entry.stats.suspicious} •
                    Harmless: {entry.stats.harmless}
                  </p>
                )}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* URL & Email Inspection Details */}
      {report.urlDetails && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center gap-2">
              <Globe className="h-5 w-5 text-cyan-400" />
              <CardTitle>URL Structural Inspection</CardTitle>
            </div>
            <CardDescription>
              Parsed safely without crawling or visiting the destination server
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Hostname
              </p>
              <p className="mt-1 break-all font-mono text-xs text-white">
                {report.urlDetails.hostname}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Protocol / TLD
              </p>
              <p className="mt-1 font-mono text-xs text-white">
                {report.urlDetails.protocol.replace(':', '').toUpperCase()} /{' '}
                {report.urlDetails.tld ? `.${report.urlDetails.tld}` : 'none'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Routable Public Host
              </p>
              <p className="mt-1 text-xs font-medium text-white">
                {report.urlDetails.isPublicRoutable ? 'Yes (Public Host)' : 'No (Private / Local)'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Structural Traits
              </p>
              <p className="mt-1 text-xs text-slate-200">
                {report.urlDetails.suspiciousCharacteristics.length > 0
                  ? `${report.urlDetails.suspiciousCharacteristics.length} characteristic(s)`
                  : 'None flagged'}
              </p>
            </div>
          </CardContent>
        </Card>
      )}

      {report.emailDetails && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center gap-2">
              <MailCheck className="h-5 w-5 text-cyan-400" />
              <CardTitle>Email Header &amp; Impersonation Checks</CardTitle>
            </div>
            <CardDescription>
              SPF, DKIM, and DMARC cannot be verified cryptographically from pasted text
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Sender Domain
              </p>
              <p className="mt-1 break-all font-mono text-xs text-white">
                {report.emailDetails.senderDomain}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Display-Name Mismatch
              </p>
              <p
                className={cn(
                  'mt-1 text-xs font-semibold',
                  report.emailDetails.displayNameMismatch ? 'text-red-400' : 'text-emerald-400'
                )}
              >
                {report.emailDetails.displayNameMismatch ? 'Mismatch Detected' : 'None Observed'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Reply-To Mismatch
              </p>
              <p
                className={cn(
                  'mt-1 text-xs font-semibold',
                  report.emailDetails.replyToMismatch ? 'text-red-400' : 'text-slate-300'
                )}
              >
                {report.emailDetails.replyToAddress
                  ? report.emailDetails.replyToMismatch
                    ? 'Mismatch Detected'
                    : 'Matches Sender Domain'
                  : 'Not Provided'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-navy-950/70 p-3.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                SPF / DKIM / DMARC
              </p>
              <p className="mt-1 text-xs font-medium text-orange-300">
                Unverified (Pasted Content)
              </p>
            </div>
          </CardContent>
        </Card>
      )}

      {report.extractedText !== undefined && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">Extracted Visible Screenshot Text</CardTitle>
            <CardDescription>
              Text transcribed in-memory from the uploaded screenshot
            </CardDescription>
          </CardHeader>
          <CardContent>
            {report.extractedText ? (
              <pre className="whitespace-pre-wrap break-words rounded-xl border border-slate-800 bg-navy-950/85 p-4 font-mono text-xs text-slate-200 leading-relaxed">
                {report.extractedText}
              </pre>
            ) : (
              <p className="text-xs text-slate-400">
                No visible text extracted (or Gemini Vision was unavailable / consent withheld).
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {/* 5 & 6: Visual Differentiation of Confirmed Threats vs Suspicious Indicators & Evidence Cards */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-cyan-400" />
              <CardTitle>Suspicious Indicators &amp; Confirmed Threats</CardTitle>
            </div>
            <CardDescription>
              Confirmed reputation matches are visually separated from unverified suspicious
              indicators ({report.indicators.length})
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {report.indicators.length === 0 ? (
              <p className="text-sm text-slate-400">
                No indicators recorded for this submission.
              </p>
            ) : (
              report.indicators.map((indicator) => {
                const statusMeta = FINDING_STATUS_META[indicator.verificationStatus];
                return (
                  <div
                    key={indicator.id}
                    className={cn('rounded-xl border p-4 space-y-2', statusMeta.cardClass)}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-sm font-semibold text-white">{indicator.indicator}</h4>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={cn(
                            'rounded-full border px-2 py-0.5 text-[11px] font-semibold',
                            statusMeta.badgeClass
                          )}
                        >
                          {statusMeta.label}
                        </span>
                        <span
                          className={cn(
                            'rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase',
                            SEVERITY_STYLES[indicator.severity]
                          )}
                        >
                          {indicator.severity}
                        </span>
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                          {(indicator.corroboratedBy ?? [indicator.source])
                            .map((s) => s.replace('_', ' '))
                            .join(' + ')}
                        </span>
                      </div>
                    </div>
                    <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                      {indicator.description}
                    </p>
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader>
            <div className="flex items-center gap-2">
              <FileText className="h-5 w-5 text-cyan-400" />
              <CardTitle>Evidence Cards</CardTitle>
            </div>
            <CardDescription>
              Extracted artifacts, verbatim phrases, and threat-feed records
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {report.evidence.map((item) => {
              const statusMeta = FINDING_STATUS_META[item.verificationStatus];
              return (
                <div
                  key={item.id}
                  className={cn('rounded-xl border p-3.5 space-y-1', statusMeta.cardClass)}
                >
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                      {item.label}
                    </p>
                    <span className="font-mono text-[10px] uppercase text-slate-400">
                      {item.source.replace('_', ' ')}
                    </span>
                  </div>
                  <p className="break-all font-mono text-xs sm:text-sm text-slate-100">
                    {item.value}
                  </p>
                </div>
              );
            })}
          </CardContent>
        </Card>
      </div>

      {/* 7. Per-Indicator Explainable AI Breakdown */}
      {report.indicatorExplanations.length > 0 && (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <HelpCircle className="h-5 w-5 text-cyan-400" />
              <CardTitle>Explainable AI Indicator Breakdown</CardTitle>
            </div>
            <CardDescription>
              What was detected, where it appeared, why it is suspicious, supporting evidence, and
              what remains uncertain
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {report.indicatorExplanations.map((exp) => {
              const statusMeta = FINDING_STATUS_META[exp.verificationStatus];
              return (
                <div
                  key={exp.indicatorId}
                  className={cn('rounded-xl border p-4 space-y-3', statusMeta.cardClass)}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="text-sm font-bold text-white">{exp.indicator}</h4>
                    <span
                      className={cn(
                        'rounded-full border px-2.5 py-0.5 text-[11px] font-semibold',
                        statusMeta.badgeClass
                      )}
                    >
                      {statusMeta.label}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
                    <div>
                      <p className="font-semibold text-slate-300">What Was Detected</p>
                      <p className="mt-1 text-slate-400 leading-relaxed">{exp.whatWasDetected}</p>
                    </div>
                    <div>
                      <p className="font-semibold text-slate-300">Where It Appeared</p>
                      <p className="mt-1 text-slate-400 leading-relaxed">{exp.whereItAppeared}</p>
                    </div>
                    <div>
                      <p className="font-semibold text-slate-300">Why It Is Suspicious</p>
                      <p className="mt-1 text-slate-400 leading-relaxed">{exp.whySuspicious}</p>
                    </div>
                    <div>
                      <p className="font-semibold text-slate-300">What Remains Uncertain</p>
                      <p className="mt-1 text-slate-400 leading-relaxed">
                        {exp.whatRemainsUncertain}
                      </p>
                    </div>
                  </div>
                  <div className="border-t border-slate-800/70 pt-2">
                    <p className="text-[11px] font-semibold text-slate-300">
                      Supporting Evidence:{' '}
                      <span className="font-mono font-normal text-slate-400">
                        {exp.supportingEvidence.join(' | ')}
                      </span>
                    </p>
                  </div>
                </div>
              );
            })}
          </CardContent>
        </Card>
      )}

      {/* 7 & 8: Overall Explanation & Context-Specific Recommendations */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-6">
          <CardHeader>
            <div className="flex items-center gap-2">
              <Lightbulb className="h-5 w-5 text-cyan-400" />
              <CardTitle>Simple Explanation</CardTitle>
            </div>
            <CardDescription>
              Clear, evidence-based summary ({report.language === 'hi' ? 'हिन्दी' : 'English'})
            </CardDescription>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-slate-200 leading-relaxed">{report.explanation}</p>
          </CardContent>
        </Card>

        <Card className="lg:col-span-6">
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
              <CardTitle>Recommended Safety Actions</CardTitle>
            </div>
            <CardDescription>Context-specific steps tailored to the detected risks</CardDescription>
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

function DemoArchiveView({ report }: { report: ScanResult }) {
  const categoryStyle = RISK_CATEGORY_STYLES[report.riskCategory];

  return (
    <div className="space-y-6">
      <DemoDataBanner context="Phase 1 Demonstration Record: Showing archived mock threat intelligence. Submit a new item in Universal Scanner to inspect live Phase 3 risk assessments." />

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

export function ResultsPage() {
  const { scanId } = useParams<{ scanId?: string }>();
  const navigate = useNavigate();
  const { scans, latestScan, liveReports, latestLiveReport, getLiveReportById, getScanById } =
    useScanStore();

  const matchedLive = scanId ? getLiveReportById(scanId) : latestLiveReport;
  const matchedDemo = scanId ? getScanById(scanId) : undefined;

  const isMissingRequestedId = Boolean(scanId && !matchedLive && !matchedDemo);
  const activeId = matchedLive?.scanId ?? matchedDemo?.id ?? latestScan.id;

  return (
    <div className="space-y-6">
      {isMissingRequestedId && (
        <Alert variant="warning">
          <AlertTriangle className="h-4 w-4" />
          <AlertTitle>Scan ID Not Found in Current Session</AlertTitle>
          <AlertDescription>
            Could not locate <span className="font-mono font-semibold">{scanId}</span>. Showing the
            most recent report instead.
          </AlertDescription>
        </Alert>
      )}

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
              New Live Scan
            </Link>
          </Button>
        </div>

        <div className="flex items-center gap-2.5 w-full sm:w-auto">
          <span className="text-xs font-medium text-slate-400 shrink-0">Report:</span>
          <Select value={activeId} onValueChange={(nextId) => navigate(`/results/${nextId}`)}>
            <SelectTrigger className="w-full sm:w-[300px]">
              <SelectValue placeholder="Select analysis report" />
            </SelectTrigger>
            <SelectContent>
              {liveReports.length > 0 && (
                <SelectGroup>
                  <SelectLabel className="px-2 py-1 text-[11px] uppercase tracking-wider text-cyan-400">
                    Session Live Risk Reports
                  </SelectLabel>
                  {liveReports.map((item) => (
                    <SelectItem key={item.scanId} value={item.scanId}>
                      <span className="font-mono text-xs">{item.scanId}</span> • {item.riskLevel} (
                      {item.riskScore})
                    </SelectItem>
                  ))}
                </SelectGroup>
              )}
              <SelectGroup>
                <SelectLabel className="px-2 py-1 text-[11px] uppercase tracking-wider text-slate-400">
                  Phase 1 Demo Archive
                </SelectLabel>
                {scans.map((item) => (
                  <SelectItem key={item.id} value={item.id}>
                    <span className="font-mono text-xs">{item.id}</span> • {item.riskCategory} (
                    {item.riskScore})
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        </div>
      </div>

      {matchedLive ? (
        <LiveRiskReportView report={matchedLive} />
      ) : (
        <DemoArchiveView report={matchedDemo ?? latestScan} />
      )}
    </div>
  );
}
