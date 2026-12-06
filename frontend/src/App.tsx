import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { ScanStoreProvider } from '@/hooks/useScanStore';
import { AppLayout } from '@/layouts/AppLayout';
import { PublicLayout } from '@/layouts/PublicLayout';
import { CommunityReportPage } from '@/pages/CommunityReportPage';
import { DashboardPage } from '@/pages/DashboardPage';
import { HistoryPage } from '@/pages/HistoryPage';
import { LandingPage } from '@/pages/LandingPage';
import { NotFoundPage } from '@/pages/NotFoundPage';
import { PrivacyCenterPage } from '@/pages/PrivacyCenterPage';
import { ResultsPage } from '@/pages/ResultsPage';
import { ScannerPage } from '@/pages/ScannerPage';

export function App() {
  return (
    <ScanStoreProvider>
      <BrowserRouter>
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
      </BrowserRouter>
    </ScanStoreProvider>
  );
}

export default App;
