import { useEffect, useState } from 'react';
import {
  AlertCircle,
  HardDrive,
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
import { LANGUAGE_OPTIONS } from '@/utils/localization';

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
  const { addReport, preferences, updatePreferences } = useScanStore();

  const [activeMode, setActiveMode] = useState<ScanMode>(() =>
    resolveInitialMode(searchParams.get('mode'))
  );
  const [language, setLanguage] = useState<ExplanationLanguage>(
    preferences.explanationLanguage
  );
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submissionError, setSubmissionError] = useState<string | null>(null);

  useEffect(() => {
    setLanguage(preferences.explanationLanguage);
  }, [preferences.explanationLanguage]);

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

  function handleLanguageSelect(nextLang: ExplanationLanguage) {
    setLanguage(nextLang);
    updatePreferences({ explanationLanguage: nextLang });
  }

  async function handleScanSubmit(payload: AnyScanInput) {
    setIsSubmitting(true);
    setSubmissionError(null);

    try {
      const report = await runLiveAnalysis({ ...payload, language });
      addReport(report);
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
                  Run evidence-based risk scoring, multi-source threat intelligence, and local
                  privacy-first saving.
                </CardDescription>
              </div>

              <div
                className="flex flex-wrap items-center gap-1.5 shrink-0 rounded-lg border border-slate-800 bg-navy-950/80 p-1"
                role="group"
                aria-label="Explanation language"
              >
                <Languages className="ml-2 mr-0.5 h-4 w-4 text-cyan-400" />
                {LANGUAGE_OPTIONS.map((option) => (
                  <button
                    key={option.value}
                    type="button"
                    disabled={isSubmitting}
                    onClick={() => handleLanguageSelect(option.value)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                      language === option.value
                        ? 'bg-blue-600/85 text-white'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {option.shortLabel === 'EN' ? 'English' : option.label}
                  </button>
                ))}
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
                <CardTitle className="text-base">Intelligent Risk Engine</CardTitle>
              </div>
            </CardHeader>
            <CardContent className="space-y-4 text-xs sm:text-sm text-slate-300">
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">1. Multi-Source Corroboration</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Aggregates deterministic checks, Gemini AI, Safe Browsing v5, VirusTotal, URLhaus,
                  and PhishTank without double-counting overlapping signals.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <p className="font-semibold text-white">2. English, Hindi &amp; Hinglish</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Switch explanation languages freely — risk scores, categories, and
                  machine-readable evidence always stay identical.
                </p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-navy-950/75 p-3.5 space-y-1">
                <div className="flex items-center gap-1.5 text-white font-semibold">
                  <HardDrive className="h-3.5 w-3.5 text-cyan-400" />
                  <span>3. Privacy-First Local Storage</span>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Only redacted metadata and risk scores are saved to this browser&apos;s{' '}
                  <code className="font-mono text-[11px]">localStorage</code>; messages, OTPs,
                  passwords, and images are excluded.
                </p>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
