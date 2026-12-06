import { useEffect, useState } from 'react';
import {
  AlertCircle,
  Image,
  Languages,
  Layers,
  Link2,
  Mail,
  MessageSquareWarning,
  ShieldCheck,
} from 'lucide-react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { CombinedScannerForm } from '@/components/scanner/CombinedScannerForm';
import { EmailScannerForm } from '@/components/scanner/EmailScannerForm';
import { MessageScannerForm } from '@/components/scanner/MessageScannerForm';
import { ScreenshotScannerForm } from '@/components/scanner/ScreenshotScannerForm';
import { UrlScannerForm } from '@/components/scanner/UrlScannerForm';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useScanStore } from '@/hooks/useScanStore';
import { runLiveAnalysis } from '@/services/analysisService';
import type { AnyScanInput, ExplanationLanguage, ScanMode } from '@/types/scan.types';

const VALID_MODES: ScanMode[] = ['message', 'url', 'email', 'screenshot', 'combined'];

function resolveInitialMode(param: string | null): ScanMode {
  if (param && (VALID_MODES as string[]).includes(param)) {
    return param as ScanMode;
  }
  return 'message';
}

export function ScannerPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const { addLiveReport } = useScanStore();

  const [activeMode, setActiveMode] = useState<ScanMode>(() =>
    resolveInitialMode(searchParams.get('mode'))
  );
  const [language, setLanguage] = useState<ExplanationLanguage>('en');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submissionError, setSubmissionError] = useState<string | null>(null);

  useEffect(() => {
    const paramMode = searchParams.get('mode');
    if (paramMode && (VALID_MODES as string[]).includes(paramMode)) {
      setActiveMode(paramMode as ScanMode);
    }
  }, [searchParams]);

  function handleTabChange(nextValue: string) {
    const mode = resolveInitialMode(nextValue);
    setActiveMode(mode);
    setSubmissionError(null);
    setSearchParams({ mode }, { replace: true });
  }

  async function handleScanSubmit(payload: AnyScanInput) {
    setIsSubmitting(true);
    setSubmissionError(null);

    try {
      const report = await runLiveAnalysis({ ...payload, language });
      addLiveReport(report);
      navigate(`/results/${report.scanId}`);
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Unable to complete live analysis. Please check your input and backend connection.';
      setSubmissionError(message);
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      {submissionError && (
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Analysis Request Error</AlertTitle>
          <AlertDescription>{submissionError}</AlertDescription>
        </Alert>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-8">
          <CardHeader>
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle>Select Threat Inspection Mode</CardTitle>
                <CardDescription className="mt-1">
                  Run evidence-based Phase 3 risk scoring, multi-source verification, and
                  explainable guidance.
                </CardDescription>
              </div>

              <div className="flex items-center gap-2 shrink-0 rounded-lg border border-slate-800 bg-navy-950/80 p-1">
                <Languages className="ml-2 h-4 w-4 text-cyan-400" />
                <button
                  type="button"
                  disabled={isSubmitting}
                  onClick={() => setLanguage('en')}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    language === 'en'
                      ? 'bg-blue-600/85 text-white'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  English
                </button>
                <button
                  type="button"
                  disabled={isSubmitting}
                  onClick={() => setLanguage('hi')}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    language === 'hi'
                      ? 'bg-blue-600/85 text-white'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  हिन्दी (Hindi)
                </button>
              </div>
            </div>
          </CardHeader>

          <CardContent>
            <Tabs value={activeMode} onValueChange={handleTabChange}>
              <TabsList className="grid h-auto w-full grid-cols-2 gap-1 sm:grid-cols-5">
                <TabsTrigger value="message" disabled={isSubmitting}>
                  <MessageSquareWarning className="h-4 w-4" />
                  <span>Message</span>
                </TabsTrigger>
                <TabsTrigger value="url" disabled={isSubmitting}>
                  <Link2 className="h-4 w-4" />
                  <span>URL</span>
                </TabsTrigger>
                <TabsTrigger value="email" disabled={isSubmitting}>
                  <Mail className="h-4 w-4" />
                  <span>Email</span>
                </TabsTrigger>
                <TabsTrigger value="screenshot" disabled={isSubmitting}>
                  <Image className="h-4 w-4" />
                  <span>Screenshot</span>
                </TabsTrigger>
                <TabsTrigger value="combined" disabled={isSubmitting}>
                  <Layers className="h-4 w-4" />
                  <span>Combined</span>
                </TabsTrigger>
              </TabsList>

              <TabsContent value="message">
                <MessageScannerForm isSubmitting={isSubmitting} onSubmit={handleScanSubmit} />
              </TabsContent>

              <TabsContent value="url">
                <UrlScannerForm isSubmitting={isSubmitting} onSubmit={handleScanSubmit} />
              </TabsContent>

              <TabsContent value="email">
                <EmailScannerForm isSubmitting={isSubmitting} onSubmit={handleScanSubmit} />
              </TabsContent>

              <TabsContent value="screenshot">
                <ScreenshotScannerForm isSubmitting={isSubmitting} onSubmit={handleScanSubmit} />
              </TabsContent>

              <TabsContent value="combined">
                <CombinedScannerForm isSubmitting={isSubmitting} onSubmit={handleScanSubmit} />
              </TabsContent>
            </Tabs>
          </CardContent>
        </Card>

        {/* Side Guidance Panel */}
        <div className="lg:col-span-4 space-y-5">
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center gap-2 text-cyan-300">
                <ShieldCheck className="h-5 w-5" />
                <CardTitle className="text-base">Phase 3 Risk Engine</CardTitle>
              </div>
            </CardHeader>
            <CardContent className="space-y-4 text-xs sm:text-sm text-slate-300">
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">1. Evidence Aggregation</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Correlates deterministic checks, Gemini AI, Safe Browsing v5, VirusTotal, URLhaus,
                  and PhishTank without double-counting overlapping signals.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">2. Deterministic Risk Score (0–100)</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Reproducible capped-bucket scoring across Confirmed URL (40), OTP/Credentials (20),
                  Urgency (10), Brand Impersonation (10), Fake Offers (10), and Domain Traits (10).
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">3. Separate Confidence &amp; Actions</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Assesses source agreement independently from score and generates English or Hindi
                  explanations and protective guidance.
                </p>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
