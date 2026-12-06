import { useMemo, useState } from 'react';
import { ArrowUpRight, Search, SlidersHorizontal } from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import { DemoDataBanner } from '@/components/DemoDataBanner';
import { RiskBadge } from '@/components/RiskBadge';
import { ScanTypeBadge } from '@/components/ScanTypeBadge';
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
import type { RiskCategory, ScanMode } from '@/types/scan.types';
import { cn } from '@/utils/cn';
import { formatShortDate } from '@/utils/formatters';
import { RISK_CATEGORY_STYLES, RISK_LEVEL_STYLES, STATUS_STYLES } from '@/utils/riskStyles';

export function HistoryPage() {
  const { scans, liveReports } = useScanStore();
  const navigate = useNavigate();

  const [query, setQuery] = useState('');
  const [modeFilter, setModeFilter] = useState<'all' | ScanMode>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | RiskCategory>('all');

  const filteredScans = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();

    return scans.filter((scan) => {
      if (modeFilter !== 'all' && scan.mode !== modeFilter) return false;
      if (categoryFilter !== 'all' && scan.riskCategory !== categoryFilter) return false;

      if (!normalizedQuery) return true;
      return (
        scan.id.toLowerCase().includes(normalizedQuery) ||
        scan.targetPreview.toLowerCase().includes(normalizedQuery) ||
        scan.threatType.toLowerCase().includes(normalizedQuery)
      );
    });
  }, [scans, query, modeFilter, categoryFilter]);

  return (
    <div className="space-y-6">
      <DemoDataBanner context="Scan History displays Phase 1 mock inspection records until Phase 4 database persistence is connected. Live Phase 3 scans run in this session appear below." />

      {liveReports.length > 0 && (
        <Card className="border-blue-500/30">
          <CardHeader className="pb-3">
            <CardTitle className="text-base">Current Session Live Risk Reports (Phase 3)</CardTitle>
            <CardDescription>
              Temporary in-memory results from real backend risk engine endpoints during this browser session
            </CardDescription>
          </CardHeader>
          <CardContent className="divide-y divide-slate-800/70">
            {liveReports.map((report) => (
              <Link
                key={report.scanId}
                to={`/results/${report.scanId}`}
                className="flex flex-col gap-2 py-3 px-2 -mx-2 rounded-lg transition-colors hover:bg-navy-800/45 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-cyan-300">
                      {report.scanId}
                    </span>
                    <ScanTypeBadge mode={report.mode} />
                    <span className="text-xs text-slate-400">
                      {formatShortDate(report.analyzedAt)}
                    </span>
                  </div>
                  <p className="truncate text-xs sm:text-sm text-slate-200">
                    {report.targetPreview}
                  </p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span
                    className={cn(
                      'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold',
                      RISK_LEVEL_STYLES[report.riskLevel].badgeClass
                    )}
                  >
                    {report.riskLevel} ({report.riskScore})
                  </span>
                  <ArrowUpRight className="h-4 w-4 text-slate-400" />
                </div>
              </Link>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-4">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <CardTitle>Inspection Archive</CardTitle>
              <CardDescription className="mt-1">
                Showing {filteredScans.length} of {scans.length} demonstration scans
              </CardDescription>
            </div>

            <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
              <div className="relative w-full sm:w-64">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search ID, target, threat..."
                  aria-label="Search scan history"
                  className="pl-9"
                />
              </div>

              <div className="flex items-center gap-2">
                <SlidersHorizontal className="hidden h-4 w-4 text-slate-400 sm:block" />
                <Select
                  value={modeFilter}
                  onValueChange={(value) => setModeFilter(value as 'all' | ScanMode)}
                >
                  <SelectTrigger className="w-full sm:w-[140px]" aria-label="Filter by scan type">
                    <SelectValue placeholder="All Types" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Types</SelectItem>
                    <SelectItem value="message">Message</SelectItem>
                    <SelectItem value="url">URL</SelectItem>
                    <SelectItem value="email">Email</SelectItem>
                    <SelectItem value="screenshot">Screenshot</SelectItem>
                  </SelectContent>
                </Select>

                <Select
                  value={categoryFilter}
                  onValueChange={(value) => setCategoryFilter(value as 'all' | RiskCategory)}
                >
                  <SelectTrigger className="w-full sm:w-[155px]" aria-label="Filter by risk category">
                    <SelectValue placeholder="All Categories" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Categories</SelectItem>
                    <SelectItem value="Critical">Critical</SelectItem>
                    <SelectItem value="High Risk">High Risk</SelectItem>
                    <SelectItem value="Warning">Warning</SelectItem>
                    <SelectItem value="Safe">Safe</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>
        </CardHeader>

        <CardContent>
          {filteredScans.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 bg-navy-950/60 py-12 text-center">
              <p className="text-sm font-medium text-slate-300">
                No scan records match the active filters.
              </p>
              <Button
                variant="outline"
                size="sm"
                className="mt-4"
                onClick={() => {
                  setQuery('');
                  setModeFilter('all');
                  setCategoryFilter('all');
                }}
              >
                Reset Filters
              </Button>
            </div>
          ) : (
            <>
              {/* Desktop Table */}
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="px-3">Scan ID</TableHead>
                      <TableHead className="px-3">Scan Type</TableHead>
                      <TableHead className="px-3">Risk Score</TableHead>
                      <TableHead className="px-3">Category</TableHead>
                      <TableHead className="px-3">Date</TableHead>
                      <TableHead className="px-3">Status</TableHead>
                      <TableHead className="px-3 text-right">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredScans.map((scan) => {
                      const riskStyle = RISK_CATEGORY_STYLES[scan.riskCategory];
                      return (
                        <TableRow
                          key={scan.id}
                          className="cursor-pointer"
                          onClick={() => navigate(`/results/${scan.id}`)}
                        >
                          <TableCell className="px-3 py-3">
                            <div className="space-y-0.5">
                              <p className="font-mono text-xs font-semibold text-cyan-300">
                                {scan.id}
                              </p>
                              <p className="max-w-[165px] 2xl:max-w-[230px] truncate text-xs text-slate-400">
                                {scan.targetPreview}
                              </p>
                            </div>
                          </TableCell>
                          <TableCell className="px-3 py-3 whitespace-nowrap">
                            <ScanTypeBadge mode={scan.mode} />
                          </TableCell>
                          <TableCell className="px-3 py-3">
                            <div className="flex items-center gap-2 min-w-[78px]">
                              <span
                                className={cn(
                                  'font-mono text-xs font-bold tabular-nums w-6',
                                  riskStyle.textClass
                                )}
                              >
                                {scan.riskScore}
                              </span>
                              <Progress
                                value={scan.riskScore}
                                className="h-1.5 w-11"
                                indicatorClassName={riskStyle.progressClass}
                              />
                            </div>
                          </TableCell>
                          <TableCell className="px-3 py-3 whitespace-nowrap">
                            <RiskBadge category={scan.riskCategory} />
                          </TableCell>
                          <TableCell className="px-3 py-3 whitespace-nowrap text-xs text-slate-300">
                            {formatShortDate(scan.submittedAt)}
                          </TableCell>
                          <TableCell className="px-3 py-3 whitespace-nowrap">
                            <span
                              className={cn(
                                'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium',
                                STATUS_STYLES[scan.status]
                              )}
                            >
                              {scan.status}
                            </span>
                          </TableCell>
                          <TableCell className="px-3 py-3 text-right whitespace-nowrap">
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-8 px-2.5"
                              asChild
                              onClick={(e) => e.stopPropagation()}
                            >
                              <Link to={`/results/${scan.id}`}>
                                Inspect
                                <ArrowUpRight className="h-3.5 w-3.5" />
                              </Link>
                            </Button>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>

              {/* Mobile Card List */}
              <div className="space-y-3 md:hidden">
                {filteredScans.map((scan) => (
                  <Link
                    key={scan.id}
                    to={`/results/${scan.id}`}
                    className="block rounded-xl border border-slate-800/85 bg-navy-950/75 p-4 space-y-3 transition-colors hover:border-cyan-500/40"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-cyan-300">
                        {scan.id}
                      </span>
                      <span
                        className={cn(
                          'inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium',
                          STATUS_STYLES[scan.status]
                        )}
                      >
                        {scan.status}
                      </span>
                    </div>

                    <p className="line-clamp-2 text-xs text-slate-300">{scan.targetPreview}</p>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <div className="flex items-center gap-2">
                        <ScanTypeBadge mode={scan.mode} />
                        <RiskBadge category={scan.riskCategory} score={scan.riskScore} />
                      </div>
                      <span className="text-[11px] text-slate-400">
                        {formatShortDate(scan.submittedAt)}
                      </span>
                    </div>
                  </Link>
                ))}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
