import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import {
  computeDashboardSummary,
  DEMO_SCAN_RESULTS,
} from '@/services/mockScanService';
import type { DashboardSummary, ScanResult } from '@/types/scan.types';

interface ScanStoreContextValue {
  scans: ScanResult[];
  summary: DashboardSummary;
  latestScan: ScanResult;
  addScanResult: (scan: ScanResult) => void;
  getScanById: (id: string) => ScanResult | undefined;
}

const ScanStoreContext = createContext<ScanStoreContextValue | null>(null);

export function ScanStoreProvider({ children }: { children: ReactNode }) {
  const [scans, setScans] = useState<ScanResult[]>(DEMO_SCAN_RESULTS);

  const addScanResult = useCallback((scan: ScanResult) => {
    setScans((prev) => [scan, ...prev]);
  }, []);

  const getScanById = useCallback(
    (id: string) => scans.find((scan) => scan.id === id),
    [scans]
  );

  const summary = useMemo(() => computeDashboardSummary(scans), [scans]);
  const latestScan = scans[0] ?? DEMO_SCAN_RESULTS[0];

  const value = useMemo(
    () => ({
      scans,
      summary,
      latestScan,
      addScanResult,
      getScanById,
    }),
    [scans, summary, latestScan, addScanResult, getScanById]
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
