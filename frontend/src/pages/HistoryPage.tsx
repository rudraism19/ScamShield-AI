import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpDown,
  ArrowUpRight,
  Download,
  Lock,
  ScanSearch,
  Search,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import { RiskBadge } from '@/components/RiskBadge';
import { ScanTypeBadge } from '@/components/ScanTypeBadge';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Progress } from '@/components/ui/progress';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useScanStore } from '@/hooks/useScanStore';
import { queryHistoryRecords } from '@/services/localHistoryService';
import type {
  HistoryQueryFilters,
  RiskLevel,
  ScanMode,
  StoredScanRecord,
  VerificationStatus,
} from '@/types/scan.types';
import { cn } from '@/utils/cn';
import { formatShortDate } from '@/utils/formatters';
import { RISK_LEVEL_STYLES, VERIFICATION_STATUS_META } from '@/utils/riskStyles';

export function HistoryPage() {
  const {
    historyRecords,
    preferences,
    storageNotice,
    dismissStorageNotice,
    deleteHistoryItem,
    clearHistory,
  } = useScanStore();
  const navigate = useNavigate();

  const [query, setQuery] = useState('');
  const [modeFilter, setModeFilter] = useState<'all' | ScanMode>('all');
  const [riskFilter, setRiskFilter] = useState<'all' | RiskLevel>('all');
  const [verificationFilter, setVerificationFilter] = useState<'all' | VerificationStatus>('all');
  const [sortBy, setSortBy] = useState<HistoryQueryFilters['sortBy']>('newest');
  const [confirmClearAll, setConfirmClearAll] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(50);

  const filteredRecords = useMemo(
    () =>
      queryHistoryRecords(historyRecords, {
        query,
        mode: modeFilter,
        riskLevel: riskFilter,
        verificationStatus: verificationFilter,
        sortBy,
      }),
    [historyRecords, query, modeFilter, riskFilter, verificationFilter, sortBy]
  );

  const visibleRecords = useMemo(
    () => filteredRecords.slice(0, visibleLimit),
    [filteredRecords, visibleLimit]
  );

  async function handleExportPdf(record: StoredScanRecord) {
    const { downloadScanPdf } = await import('@/services/pdfReportService');
    downloadScanPdf(record, preferences.explanationLanguage);
  }

  const hasActiveFilters =
    query.trim().length > 0 ||
    modeFilter !== 'all' ||
    riskFilter !== 'all' ||
    verificationFilter !== 'all' ||
    sortBy !== 'newest';

  function resetFilters() {
    setQuery('');
    setModeFilter('all');
    setRiskFilter('all');
    setVerificationFilter('all');
    setSortBy('newest');
  }

  return (
    <div className="space-y-6">
      <div
        role="note"
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/25 bg-cyan-500/[0.06] px-4 py-3 text-xs sm:text-sm text-slate-200"
      >
        <div className="flex items-start gap-3">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
          <div className="leading-relaxed">
            <span className="font-semibold text-cyan-300">Privacy-First Local History</span>
            <span className="mx-1.5 text-slate-500">•</span>
            <span>
              Only scan IDs, timestamps, risk scores, classifications, and redacted metadata persist
              in your browser. Original messages, OTPs, passwords, full email contents, and
              screenshots are never written to <code className="font-mono text-xs">localStorage</code>.
            </span>
          </div>
        </div>
        <Button variant="outline" size="sm" asChild className="shrink-0">
          <Link to="/privacy">Privacy Controls</Link>
        </Button>
      </div>

      {storageNotice && (
        <Alert variant="warning">
          <AlertTriangle className="h-4 w-4" />
          <AlertTitle>Local Storage Recovery Notice</AlertTitle>
          <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
            <span>{storageNotice}</span>
            <Button variant="ghost" size="sm" onClick={dismissStorageNotice}>
              Dismiss
            </Button>
          </AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader className="pb-4 space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Browser-Local Scan History</CardTitle>
              <CardDescription className="mt-1">
                Showing {filteredRecords.length} of {historyRecords.length} locally saved scan(s)
              </CardDescription>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {historyRecords.length > 0 && !confirmClearAll && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setConfirmClearAll(true)}
                  className="border-red-500/40 text-red-300 hover:bg-red-500/15 hover:text-red-200"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Clear All History
                </Button>
              )}

              {confirmClearAll && (
                <div className="flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-1.5">
                  <span className="text-xs font-medium text-red-200">Delete all local scans?</span>
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    className="h-7 px-2.5 text-xs"
                    onClick={() => {
                      clearHistory();
                      setConfirmClearAll(false);
                    }}
                  >
                    Confirm Clear
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-7 px-2 text-xs"
                    onClick={() => setConfirmClearAll(false)}
                  >
                    Cancel
                  </Button>
                </div>
              )}

              <Button size="sm" asChild>
                <Link to="/scanner">
                  <ScanSearch className="h-3.5 w-3.5" />
                  New Scan
                </Link>
              </Button>
            </div>
          </div>

          {/* Search, Filter & Sort Controls */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-12">
            <div className="relative lg:col-span-4">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search scan ID, category, target..."
                aria-label="Search scan history"
                className="pl-9"
              />
            </div>

            <div className="lg:col-span-2">
              <Select
                value={modeFilter}
                onValueChange={(value) => setModeFilter(value as 'all' | ScanMode)}
              >
                <SelectTrigger aria-label="Filter by scan type">
                  <SlidersHorizontal className="mr-1.5 h-3.5 w-3.5 text-slate-400" />
                  <SelectValue placeholder="All Types" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Types</SelectItem>
                  <SelectItem value="message">Message</SelectItem>
                  <SelectItem value="url">URL</SelectItem>
                  <SelectItem value="email">Email</SelectItem>
                  <SelectItem value="screenshot">Screenshot</SelectItem>
                  <SelectItem value="combined">Combined</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="lg:col-span-2">
              <Select
                value={riskFilter}
                onValueChange={(value) => setRiskFilter(value as 'all' | RiskLevel)}
              >
                <SelectTrigger aria-label="Filter by risk level">
                  <SelectValue placeholder="All Risk Levels" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Risk Levels</SelectItem>
                  <SelectItem value="CRITICAL">Critical (75–100)</SelectItem>
                  <SelectItem value="HIGH">High (50–74)</SelectItem>
                  <SelectItem value="MODERATE">Moderate (25–49)</SelectItem>
                  <SelectItem value="LOW">Low (0–24)</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="lg:col-span-2">
              <Select
                value={verificationFilter}
                onValueChange={(value) =>
                  setVerificationFilter(value as 'all' | VerificationStatus)
                }
              >
                <SelectTrigger aria-label="Filter by verification status">
                  <SelectValue placeholder="All Verdicts" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Verdicts</SelectItem>
                  <SelectItem value="VERIFIED_THREAT">Verified Threat</SelectItem>
                  <SelectItem value="SUSPICIOUS_UNVERIFIED">Suspicious Unverified</SelectItem>
                  <SelectItem value="NO_KNOWN_THREAT_FOUND">No Known Threat</SelectItem>
                  <SelectItem value="INCONCLUSIVE">Inconclusive</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="lg:col-span-2">
              <Select
                value={sortBy}
                onValueChange={(value) => setSortBy(value as HistoryQueryFilters['sortBy'])}
              >
                <SelectTrigger aria-label="Sort scan history">
                  <ArrowUpDown className="mr-1.5 h-3.5 w-3.5 text-slate-400" />
                  <SelectValue placeholder="Sort order" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="newest">Newest First</SelectItem>
                  <SelectItem value="oldest">Oldest First</SelectItem>
                  <SelectItem value="highest_risk">Highest Risk</SelectItem>
                  <SelectItem value="lowest_risk">Lowest Risk</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardHeader>

        <CardContent>
          {historyRecords.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 bg-navy-950/60 py-14 px-4 text-center">
              <ScanSearch className="mx-auto h-9 w-9 text-cyan-400/70" />
              <p className="mt-3 text-base font-semibold text-white">No local scan history yet</p>
              <p className="mx-auto mt-1 max-w-md text-xs sm:text-sm text-slate-400">
                Scans run in Universal Scanner are saved privately inside this browser and survive
                page refreshes until you delete them.
              </p>
              <Button size="sm" className="mt-5" asChild>
                <Link to="/scanner">Run First Scan</Link>
              </Button>
            </div>
          ) : filteredRecords.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 bg-navy-950/60 py-12 text-center">
              <p className="text-sm font-medium text-slate-300">
                No scan records match the active filters.
              </p>
              {hasActiveFilters && (
                <Button variant="outline" size="sm" className="mt-4" onClick={resetFilters}>
                  Reset Filters
                </Button>
              )}
            </div>
          ) : (
            <>
              {/* Desktop Table */}
              <div className="hidden lg:block">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="px-3">Scan ID &amp; Redacted Metadata</TableHead>
                      <TableHead className="px-3">Type</TableHead>
                      <TableHead className="px-3">Score</TableHead>
                      <TableHead className="px-3">Risk Level</TableHead>
                      <TableHead className="px-3">Verification</TableHead>
                      <TableHead className="px-3">Date</TableHead>
                      <TableHead className="px-3 text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visibleRecords.map((record) => {
                      const riskStyle = RISK_LEVEL_STYLES[record.riskLevel];
                      const verifMeta = VERIFICATION_STATUS_META[record.verificationStatus];
                      return (
                        <TableRow
                          key={record.scanId}
                          className="cursor-pointer"
                          onClick={() => navigate(`/results/${record.scanId}`)}
                        >
                          <TableCell className="px-3 py-3">
                            <div className="space-y-1">
                              <p className="font-mono text-xs font-semibold text-cyan-300">
                                {record.scanId}
                              </p>
                              <p className="max-w-[230px] truncate text-xs text-slate-300">
                                {record.redactedTargetLabel}
                              </p>
                              {record.categories.length > 0 && (
                                <div className="flex flex-wrap gap-1">
                                  {record.categories.slice(0, 2).map((cat) => (
                                    <Badge key={cat} variant="secondary" className="text-[10px]">
                                      {cat}
                                    </Badge>
                                  ))}
                                </div>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="px-3 py-3 whitespace-nowrap">
                            <ScanTypeBadge mode={record.mode} />
                          </TableCell>
                          <TableCell className="px-3 py-3">
                            <div className="flex items-center gap-2 min-w-[78px]">
                              <span
                                className={cn(
                                  'font-mono text-xs font-bold tabular-nums w-6',
                                  riskStyle.textClass
                                )}
                              >
                                {record.riskScore}
                              </span>
                              <Progress
                                value={record.riskScore}
                                className="h-1.5 w-12"
                                indicatorClassName={riskStyle.progressClass}
                              />
                            </div>
                          </TableCell>
                          <TableCell className="px-3 py-3 whitespace-nowrap">
                            <RiskBadge riskLevel={record.riskLevel} />
                          </TableCell>
                          <TableCell className="px-3 py-3 whitespace-nowrap">
                            <span
                              className={cn(
                                'inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium',
                                verifMeta.badgeClass
                              )}
                            >
                              {verifMeta.label}
                            </span>
                          </TableCell>
                          <TableCell className="px-3 py-3 whitespace-nowrap text-xs text-slate-300">
                            {formatShortDate(record.analyzedAt)}
                          </TableCell>
                          <TableCell
                            className="px-3 py-3 text-right whitespace-nowrap"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="inline-flex items-center gap-1">
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                className="h-8 px-2"
                                title="Download PDF Security Report"
                                aria-label={`Download PDF report for ${record.scanId}`}
                                onClick={() => void handleExportPdf(record)}
                              >
                                <Download className="h-3.5 w-3.5 text-cyan-300" />
                              </Button>
                              <Button variant="ghost" size="sm" className="h-8 px-2" asChild>
                                <Link
                                  to={`/results/${record.scanId}`}
                                  aria-label={`Inspect ${record.scanId}`}
                                >
                                  <ArrowUpRight className="h-3.5 w-3.5" />
                                </Link>
                              </Button>
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                className="h-8 px-2 text-slate-400 hover:text-red-300"
                                title="Delete local history entry"
                                aria-label={`Delete scan ${record.scanId}`}
                                onClick={() => deleteHistoryItem(record.scanId)}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>

              {/* Mobile & Tablet Card List */}
              <div className="space-y-3 lg:hidden">
                {visibleRecords.map((record) => {
                  const verifMeta = VERIFICATION_STATUS_META[record.verificationStatus];
                  return (
                    <div
                      key={record.scanId}
                      className="rounded-xl border border-slate-800/85 bg-navy-950/75 p-4 space-y-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <Link
                          to={`/results/${record.scanId}`}
                          className="font-mono text-xs font-semibold text-cyan-300 hover:underline"
                        >
                          {record.scanId}
                        </Link>
                        <span
                          className={cn(
                            'inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium',
                            verifMeta.badgeClass
                          )}
                        >
                          {verifMeta.label}
                        </span>
                      </div>

                      <Link to={`/results/${record.scanId}`} className="block space-y-2">
                        <p className="line-clamp-2 text-xs text-slate-300">
                          {record.redactedTargetLabel}
                        </p>

                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <ScanTypeBadge mode={record.mode} />
                            <RiskBadge riskLevel={record.riskLevel} score={record.riskScore} />
                          </div>
                          <span className="text-[11px] text-slate-400">
                            {formatShortDate(record.analyzedAt)}
                          </span>
                        </div>
                      </Link>

                      <div className="flex items-center justify-end gap-2 border-t border-slate-800/70 pt-2.5">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-7 px-2.5 text-xs"
                          onClick={() => void handleExportPdf(record)}
                        >
                          <Download className="h-3 w-3" />
                          PDF
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-7 px-2.5 text-xs text-red-300 border-red-500/35 hover:bg-red-500/15"
                          onClick={() => deleteHistoryItem(record.scanId)}
                        >
                          <Trash2 className="h-3 w-3" />
                          Delete
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>

              {filteredRecords.length > visibleLimit && (
                <div className="mt-4 flex justify-center">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setVisibleLimit((prev) => prev + 50)}
                  >
                    Show more ({filteredRecords.length - visibleLimit} remaining)
                  </Button>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
