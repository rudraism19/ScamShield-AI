import { BarChart3, PieChart as PieIcon } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type {
  LocalRiskDistributionItem,
  ScanTypeDistributionItem,
} from '@/types/scan.types';

interface RiskDistributionChartProps {
  distribution: LocalRiskDistributionItem[];
  scanTypeDistribution: ScanTypeDistributionItem[];
}

export function RiskDistributionChart({
  distribution,
  scanTypeDistribution,
}: RiskDistributionChartProps) {
  const totalCount = distribution.reduce((acc, item) => acc + item.count, 0);

  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
      <Card className="xl:col-span-5">
        <CardHeader className="pb-2">
          <div className="flex items-center justify-between gap-2">
            <div>
              <CardTitle>Risk Distribution</CardTitle>
              <CardDescription className="mt-1">
                Breakdown by risk level (Browser-Local History)
              </CardDescription>
            </div>
            <span className="rounded-md border border-slate-700/80 bg-navy-950/70 px-2.5 py-1 font-mono text-xs text-slate-300 tabular-nums">
              {totalCount} local
            </span>
          </div>
        </CardHeader>
        <CardContent>
          {totalCount === 0 ? (
            <div className="flex h-[220px] flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-navy-950/50 text-center px-4">
              <PieIcon className="h-8 w-8 text-slate-600 mb-2" />
              <p className="text-sm font-medium text-slate-300">No local scan data yet</p>
              <p className="mt-1 text-xs text-slate-500">
                Complete your first scan to populate real risk-level distribution charts.
              </p>
            </div>
          ) : (
            <div className="h-[220px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={distribution.filter((d) => d.count > 0)}
                    dataKey="count"
                    nameKey="label"
                    cx="50%"
                    cy="50%"
                    innerRadius={56}
                    outerRadius={84}
                    paddingAngle={3}
                    stroke="rgba(8,16,32,0.9)"
                    strokeWidth={2}
                  >
                    {distribution
                      .filter((d) => d.count > 0)
                      .map((entry) => (
                        <Cell key={entry.level} fill={entry.color} />
                      ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#081020',
                      borderColor: '#1e293b',
                      borderRadius: '0.6rem',
                      color: '#f8fafc',
                      fontSize: '12px',
                    }}
                    itemStyle={{ color: '#e2e8f0' }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}

          <div className="mt-3 grid grid-cols-2 gap-2.5">
            {distribution.map((item) => {
              const pct = totalCount > 0 ? Math.round((item.count / totalCount) * 100) : 0;
              return (
                <div
                  key={item.level}
                  className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-navy-950/60 px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="h-2.5 w-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: item.color }}
                    />
                    <span className="text-slate-300 font-medium">{item.label}</span>
                  </div>
                  <span className="font-mono text-slate-200 tabular-nums">
                    {item.count} <span className="text-slate-500">({pct}%)</span>
                  </span>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>

      <Card className="xl:col-span-7">
        <CardHeader className="pb-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Scan-Type Distribution</CardTitle>
              <CardDescription className="mt-1">
                Scans vs high-risk or confirmed threats by inspection mode (Browser-Local)
              </CardDescription>
            </div>
            <div className="flex items-center gap-4 text-xs text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-blue-500" />
                Total Scans
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-red-500" />
                High-Risk / Confirmed
              </span>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {totalCount === 0 ? (
            <div className="flex h-[285px] flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-navy-950/50 text-center px-4">
              <BarChart3 className="h-8 w-8 text-slate-600 mb-2" />
              <p className="text-sm font-medium text-slate-300">No scans recorded locally</p>
              <p className="mt-1 max-w-md text-xs text-slate-500">
                Run checks across Message, URL, Email, Screenshot, or Combined scanners to track
                distribution directly inside this browser.
              </p>
            </div>
          ) : (
            <div className="h-[285px] w-full pt-2">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={scanTypeDistribution} barGap={6}>
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="rgba(148,163,184,0.12)"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="label"
                    stroke="#94a3b8"
                    fontSize={12}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    stroke="#94a3b8"
                    fontSize={12}
                    tickLine={false}
                    axisLine={false}
                    width={32}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(56, 189, 248, 0.06)' }}
                    contentStyle={{
                      backgroundColor: '#081020',
                      borderColor: '#1e293b',
                      borderRadius: '0.6rem',
                      color: '#f8fafc',
                      fontSize: '12px',
                    }}
                  />
                  <Bar
                    dataKey="count"
                    name="Total Scans"
                    fill="#3B82F6"
                    radius={[5, 5, 0, 0]}
                    maxBarSize={32}
                  />
                  <Bar
                    dataKey="highRiskOrConfirmed"
                    name="High-Risk / Confirmed"
                    fill="#EF4444"
                    radius={[5, 5, 0, 0]}
                    maxBarSize={32}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
