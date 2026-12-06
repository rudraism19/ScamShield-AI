import { lazy, Suspense } from 'react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { ScanStoreProvider } from '@/hooks/useScanStore';
import { AppLayout } from '@/layouts/AppLayout';
import { PublicLayout } from '@/layouts/PublicLayout';
import { LandingPage } from '@/pages/LandingPage';

const DashboardPage = lazy(() =>
  import('@/pages/DashboardPage').then((m) => ({ default: m.DashboardPage }))
);
const ScannerPage = lazy(() =>
  import('@/pages/ScannerPage').then((m) => ({ default: m.ScannerPage }))
);
const ResultsPage = lazy(() =>
  import('@/pages/ResultsPage').then((m) => ({ default: m.ResultsPage }))
);
const HistoryPage = lazy(() =>
  import('@/pages/HistoryPage').then((m) => ({ default: m.HistoryPage }))
);
const CommunityReportPage = lazy(() =>
  import('@/pages/CommunityReportPage').then((m) => ({ default: m.CommunityReportPage }))
);
const PrivacyCenterPage = lazy(() =>
  import('@/pages/PrivacyCenterPage').then((m) => ({ default: m.PrivacyCenterPage }))
);
const NotFoundPage = lazy(() =>
  import('@/pages/NotFoundPage').then((m) => ({ default: m.NotFoundPage }))
);

function RouteLoadingFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex min-h-[45vh] items-center justify-center text-sm text-slate-400"
    >
      <div className="flex items-center gap-2.5 rounded-xl border border-slate-800 bg-navy-900/70 px-4 py-3">
        <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-cyan-400" />
        <span>Loading view...</span>
      </div>
    </div>
  );
}

export function App() {
  return (
    <ScanStoreProvider>
      <BrowserRouter>
        <Suspense fallback={<RouteLoadingFallback />}>
          <Routes>
            <Route element={<PublicLayout />}>
              <Route path="/" element={<LandingPage />} />
            </Route>

            <Route element={<AppLayout />}>
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/scanner" element={<ScannerPage />} />
              <Route path="/results" element={<ResultsPage />} />
              <Route path="/results/:scanId" element={<ResultsPage />} />
              <Route path="/history" element={<HistoryPage />} />
              <Route path="/community-report" element={<CommunityReportPage />} />
              <Route path="/privacy" element={<PrivacyCenterPage />} />
            </Route>

            <Route element={<PublicLayout />}>
              <Route path="*" element={<NotFoundPage />} />
            </Route>
          </Routes>
        </Suspense>
      </BrowserRouter>
    </ScanStoreProvider>
  );
}

export default App;
