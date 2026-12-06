import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import {
  computeDashboardSummary,
  DEMO_SCAN_RESULTS,
} from '@/services/mockScanService';
import type { DashboardSummary, LiveAnalysisReport, ScanResult } from '@/types/scan.types';

interface ScanStoreContextValue {
  scans: ScanResult[];
  summary: DashboardSummary;
  latestScan: ScanResult;
  liveReports: LiveAnalysisReport[];
  latestLiveReport: LiveAnalysisReport | null;
  addLiveReport: (report: LiveAnalysisReport) => void;
  getLiveReportById: (analysisId: string) => LiveAnalysisReport | undefined;
  getScanById: (id: string) => ScanResult | undefined;
}

const ScanStoreContext = createContext<ScanStoreContextValue | null>(null);

export function ScanStoreProvider({ children }: { children: ReactNode }) {
  // Phase 1 mock dashboard statistics and history archive (preserved until Phase 4 database)
  const [scans] = useState<ScanResult[]>(DEMO_SCAN_RESULTS);

  // Phase 2 live analysis results from real backend endpoints during this session
  const [liveReports, setLiveReports] = useState<LiveAnalysisReport[]>([]);

  const addLiveReport = useCallback((report: LiveAnalysisReport) => {
    setLiveReports((prev) => [report, ...prev]);
  }, []);

  const getLiveReportById = useCallback(
    (analysisId: string) => liveReports.find((r) => r.analysisId === analysisId),
    [liveReports]
  );

  const getScanById = useCallback(
    (id: string) => scans.find((scan) => scan.id === id),
    [scans]
  );

  const summary = useMemo(() => computeDashboardSummary(scans), [scans]);
  const latestScan = scans[0] ?? DEMO_SCAN_RESULTS[0];
  const latestLiveReport = liveReports[0] ?? null;

  const value = useMemo(
    () => ({
      scans,
      summary,
      latestScan,
      liveReports,
      latestLiveReport,
      addLiveReport,
      getLiveReportById,
      getScanById,
    }),
    [
      scans,
      summary,
      latestScan,
      liveReports,
      latestLiveReport,
      addLiveReport,
      getLiveReportById,
      getScanById,
    ]
  );

  return <ScanStoreContext.Provider value={value}>{children}</ScanStoreContext.Provider>;
}

export function useScanStore(): ScanStoreContextValue {
  const context = useContext(ScanStoreContext);
  if (!context) {
    throw new Error('useScanStore must be used inside ScanStoreProvider');
  }
  return context;
}
