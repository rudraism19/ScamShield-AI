import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  COMMUNITY_REPORTS_STORAGE_KEY,
  defaultCommunityStorageAdapter,
  type CommunityStorageDescriptor,
  type SubmitCommunityUrlInput,
} from '@/services/communityReportService';
import {
  clearScanHistory,
  computeLocalDashboardSummary,
  deleteHistoryEntry,
  estimateLocalStorageBytes,
  HISTORY_STORAGE_KEY,
  loadScanHistory,
  saveReportToHistory,
} from '@/services/localHistoryService';
import {
  clearPreferences,
  loadPreferences,
  PREFERENCES_STORAGE_KEY,
  savePreferences,
} from '@/services/preferencesService';
import type {
  AnyDisplayReport,
  CommunityUrlReport,
  DashboardSummary,
  LiveAnalysisReport,
  StoredScanRecord,
  UserPreferences,
} from '@/types/scan.types';

interface ScanStoreContextValue {
  historyRecords: StoredScanRecord[];
  latestReport: AnyDisplayReport | null;
  summary: DashboardSummary;
  preferences: UserPreferences;
  communityReports: CommunityUrlReport[];
  communityDescriptor: CommunityStorageDescriptor;
  storageNotice: string | null;
  estimatedStorageBytes: number;
  addReport: (report: LiveAnalysisReport) => void;
  getReportById: (scanId: string) => AnyDisplayReport | undefined;
  deleteHistoryItem: (scanId: string) => void;
  clearHistory: () => void;
  updatePreferences: (
    updates: Partial<Pick<UserPreferences, 'explanationLanguage' | 'enableVirusTotalByDefault'>>
  ) => void;
  resetPreferences: () => void;
  submitCommunityUrl: (input: SubmitCommunityUrlInput) => CommunityUrlReport;
  deleteCommunityReport: (id: string) => void;
  clearCommunityReports: () => void;
  clearAllLocalData: () => void;
  dismissStorageNotice: () => void;
}

const ScanStoreContext = createContext<ScanStoreContextValue | null>(null);

export function ScanStoreProvider({ children }: { children: ReactNode }) {
  const initialHistory = useMemo(() => loadScanHistory(), []);
  const initialPreferences = useMemo(() => loadPreferences(), []);
  const initialCommunity = useMemo(() => defaultCommunityStorageAdapter.list(), []);

  const [historyRecords, setHistoryRecords] = useState<StoredScanRecord[]>(
    initialHistory.records
  );
  // Active-tab full reports stay strictly in memory (cleared on refresh; never stored unredacted)
  const [sessionLiveReports, setSessionLiveReports] = useState<
    Record<string, LiveAnalysisReport>
  >({});
  const [preferences, setPreferences] = useState<UserPreferences>(
    initialPreferences.preferences
  );
  const [communityReports, setCommunityReports] = useState<CommunityUrlReport[]>(
    initialCommunity.reports
  );

  const [storageNotice, setStorageNotice] = useState<string | null>(() => {
    const notices: string[] = [];
    if (initialHistory.recoveredCorruptedCount > 0) {
      notices.push(
        `Recovered from ${initialHistory.recoveredCorruptedCount} corrupted local history entry/entries.`
      );
    }
    if (initialHistory.storageError) {
      notices.push(initialHistory.storageError);
    }
    if (initialPreferences.recoveredFromError) {
      notices.push('Invalid saved preferences were reset to defaults.');
    }
    if (initialCommunity.recoveredCorruptedCount > 0 || initialCommunity.storageError) {
      notices.push(
        initialCommunity.storageError ??
          'Corrupted local community reports were cleaned safely.'
      );
    }
    return notices.length > 0 ? notices.join(' ') : null;
  });

  const addReport = useCallback((report: LiveAnalysisReport) => {
    setSessionLiveReports((prev) => ({
      ...prev,
      [report.scanId]: report,
    }));

    const result = saveReportToHistory(report);
    setHistoryRecords(result.records);
    if (result.storageError) {
      setStorageNotice(result.storageError);
    }
  }, []);

  const getReportById = useCallback(
    (scanId: string): AnyDisplayReport | undefined => {
      if (sessionLiveReports[scanId]) {
        return sessionLiveReports[scanId];
      }
      return historyRecords.find((record) => record.scanId === scanId);
    },
    [sessionLiveReports, historyRecords]
  );

  const deleteHistoryItem = useCallback((scanId: string) => {
    setSessionLiveReports((prev) => {
      if (!(scanId in prev)) return prev;
      const next = { ...prev };
      delete next[scanId];
      return next;
    });
    const result = deleteHistoryEntry(scanId);
    setHistoryRecords(result.records);
    if (result.storageError) {
      setStorageNotice(result.storageError);
    }
  }, []);

  const clearHistory = useCallback(() => {
    setSessionLiveReports({});
    const next = clearScanHistory();
    setHistoryRecords(next);
  }, []);

  const updatePreferences = useCallback(
    (
      updates: Partial<Pick<UserPreferences, 'explanationLanguage' | 'enableVirusTotalByDefault'>>
    ) => {
      const result = savePreferences(updates);
      setPreferences(result.preferences);
      if (result.storageError) {
        setStorageNotice(result.storageError);
      }
    },
    []
  );

  const resetPreferences = useCallback(() => {
    setPreferences(clearPreferences());
  }, []);

  const submitCommunityUrl = useCallback((input: SubmitCommunityUrlInput) => {
    const result = defaultCommunityStorageAdapter.submit(input);
    const listed = defaultCommunityStorageAdapter.list();
    setCommunityReports(listed.reports);
    if (result.storageError) {
      setStorageNotice(result.storageError);
    }
    return result.report;
  }, []);

  const deleteCommunityReport = useCallback((id: string) => {
    const next = defaultCommunityStorageAdapter.remove(id);
    setCommunityReports(next);
  }, []);

  const clearCommunityReports = useCallback(() => {
    defaultCommunityStorageAdapter.clear();
    setCommunityReports([]);
  }, []);

  const clearAllLocalData = useCallback(() => {
    setSessionLiveReports({});
    setHistoryRecords(clearScanHistory());
    defaultCommunityStorageAdapter.clear();
    setCommunityReports([]);
    setPreferences(clearPreferences());
    setStorageNotice(null);
  }, []);

  const dismissStorageNotice = useCallback(() => {
    setStorageNotice(null);
  }, []);

  const summary = useMemo(
    () => computeLocalDashboardSummary(historyRecords),
    [historyRecords]
  );

  const latestReport = useMemo<AnyDisplayReport | null>(() => {
    const newestStored = historyRecords[0];
    if (!newestStored) {
      const firstLive = Object.values(sessionLiveReports)[0];
      return firstLive ?? null;
    }
    return sessionLiveReports[newestStored.scanId] ?? newestStored;
  }, [historyRecords, sessionLiveReports]);

  const communityDescriptor = useMemo(
    () => defaultCommunityStorageAdapter.describe(),
    []
  );

  const estimatedStorageBytes = useMemo(
    () =>
      estimateLocalStorageBytes([
        HISTORY_STORAGE_KEY,
        PREFERENCES_STORAGE_KEY,
        COMMUNITY_REPORTS_STORAGE_KEY,
      ]),
    // Re-evaluate whenever any local store array/object updates
    [historyRecords, preferences, communityReports]
  );

  const value = useMemo<ScanStoreContextValue>(
    () => ({
      historyRecords,
      latestReport,
      summary,
      preferences,
      communityReports,
      communityDescriptor,
      storageNotice,
      estimatedStorageBytes,
      addReport,
      getReportById,
      deleteHistoryItem,
      clearHistory,
      updatePreferences,
      resetPreferences,
      submitCommunityUrl,
      deleteCommunityReport,
      clearCommunityReports,
      clearAllLocalData,
      dismissStorageNotice,
    }),
    [
      historyRecords,
      latestReport,
      summary,
      preferences,
      communityReports,
      communityDescriptor,
      storageNotice,
      estimatedStorageBytes,
      addReport,
      getReportById,
      deleteHistoryItem,
      clearHistory,
      updatePreferences,
      resetPreferences,
      submitCommunityUrl,
      deleteCommunityReport,
      clearCommunityReports,
      clearAllLocalData,
      dismissStorageNotice,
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
