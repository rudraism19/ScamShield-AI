import { useEffect, useState } from 'react';
import {
  AlertCircle,
  Image,
  Link2,
  Mail,
  MessageSquareWarning,
  ShieldCheck,
} from 'lucide-react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { EmailScannerForm } from '@/components/scanner/EmailScannerForm';
import { MessageScannerForm } from '@/components/scanner/MessageScannerForm';
import { ScreenshotScannerForm } from '@/components/scanner/ScreenshotScannerForm';
import { UrlScannerForm } from '@/components/scanner/UrlScannerForm';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useScanStore } from '@/hooks/useScanStore';
import { runLiveAnalysis } from '@/services/analysisService';
import type { AnyScanInput, ScanMode } from '@/types/scan.types';

const VALID_MODES: ScanMode[] = ['message', 'url', 'email', 'screenshot'];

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
      const report = await runLiveAnalysis(payload);
      addLiveReport(report);
      navigate(`/results/${report.analysisId}`);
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
            <CardTitle>Select Threat Inspection Mode</CardTitle>
            <CardDescription>
              Submit suspicious artifacts directly to the live Phase 2 ScamShield AI backend
              analysis endpoints.
            </CardDescription>
          </CardHeader>

          <CardContent>
            <Tabs value={activeMode} onValueChange={handleTabChange}>
              <TabsList className="grid h-auto w-full grid-cols-2 gap-1 sm:grid-cols-4">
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
            </Tabs>
          </CardContent>
        </Card>

        {/* Side Guidance Panel */}
        <div className="lg:col-span-4 space-y-5">
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center gap-2 text-cyan-300">
                <ShieldCheck className="h-5 w-5" />
                <CardTitle className="text-base">Phase 2 Analysis Pipeline</CardTitle>
              </div>
            </CardHeader>
            <CardContent className="space-y-4 text-xs sm:text-sm text-slate-300">
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">1. Deterministic &amp; SSRF-Safe Checks</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Inputs are validated via Zod schemas, checked for social-engineering &amp; fake-offer
                  signals, and inspected structurally without ever visiting untrusted URLs.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">2. Threat Reputation Feeds</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  URLs query <span className="text-cyan-300">Google Safe Browsing v5</span> and
                  optional <span className="text-cyan-300">VirusTotal v3</span>. Unavailable keys
                  are reported honestly.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">3. Gemini Multimodal AI Reasoning</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Google Gemini analyzes text and consented screenshots inside untrusted-data
                  boundaries to produce structured evidence and protective actions.
                </p>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
