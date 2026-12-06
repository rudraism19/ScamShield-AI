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
import { DemoDataBanner } from '@/components/DemoDataBanner';
import { EmailScannerForm } from '@/components/scanner/EmailScannerForm';
import { MessageScannerForm } from '@/components/scanner/MessageScannerForm';
import { ScreenshotScannerForm } from '@/components/scanner/ScreenshotScannerForm';
import { UrlScannerForm } from '@/components/scanner/UrlScannerForm';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useScanStore } from '@/hooks/useScanStore';
import { runDemoScan } from '@/services/mockScanService';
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
  const { addScanResult } = useScanStore();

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
      const { result } = await runDemoScan(payload);
      addScanResult(result);
      navigate(`/results/${result.id}`);
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Unable to complete scan validation. Please check your input and try again.';
      setSubmissionError(message);
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <DemoDataBanner context="Universal Scanner validates inputs against the Express Zod schema when the API is online and generates structured Phase 1 demonstration threat reports." />

      {submissionError && (
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Scan Validation Error</AlertTitle>
          <AlertDescription>{submissionError}</AlertDescription>
        </Alert>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-8">
          <CardHeader>
            <CardTitle>Select Threat Inspection Mode</CardTitle>
            <CardDescription>
              Choose the input channel matching the suspicious content you want to verify.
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
                <CardTitle className="text-base">Inspection Pipeline</CardTitle>
              </div>
            </CardHeader>
            <CardContent className="space-y-4 text-xs sm:text-sm text-slate-300">
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">1. Client & API Validation</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Inputs are verified on-device and via{' '}
                  <code className="font-mono text-cyan-300">POST /api/scans/validate</code> using
                  Zod schemas.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">2. Phase 1 Demo Triage</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Generates a deterministic demonstration report showing risk score, threat category,
                  indicators, and recommended actions.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">3. Future Live Engines</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Gemini multimodal reasoning, Google Safe Browsing, VirusTotal, and Supabase
                  persistence integrate in upcoming phases.
                </p>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
