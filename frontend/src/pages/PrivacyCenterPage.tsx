import { useState } from 'react';
import {
  CheckCircle2,
  Database,
  EyeOff,
  Globe,
  HardDrive,
  Languages,
  Lock,
  RotateCcw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useScanStore } from '@/hooks/useScanStore';
import { formatBytes } from '@/utils/formatters';
import { LANGUAGE_OPTIONS } from '@/utils/localization';

export function PrivacyCenterPage() {
  const {
    historyRecords,
    communityReports,
    preferences,
    estimatedStorageBytes,
    updatePreferences,
    clearHistory,
    clearCommunityReports,
    resetPreferences,
    clearAllLocalData,
  } = useScanStore();

  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  return (
    <div className="space-y-6">
      {statusMessage && (
        <Alert variant="safe">
          <CheckCircle2 className="h-4 w-4" />
          <AlertTitle>Privacy Action Completed</AlertTitle>
          <AlertDescription>{statusMessage}</AlertDescription>
        </Alert>
      )}

      {/* Privacy Pillars */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Lock className="h-5 w-5 text-cyan-400" />
              <CardTitle>Zero-Login Privacy Architecture</CardTitle>
            </div>
            <CardDescription>
              No user accounts, logins, cloud profiles, or tracking cookies
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs sm:text-sm text-slate-300 leading-relaxed">
            <p>
              ScamShield AI works immediately with <strong className="text-white">zero login</strong>.
              No authentication tokens, email registrations, user IDs, or behavioral analytics
              profiles exist.
            </p>
            <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-3.5 space-y-2 text-xs">
              <p className="font-semibold text-emerald-300 flex items-center gap-1.5">
                <ShieldCheck className="h-4 w-4" />
                Strict Data Retention &amp; Backend Policy
              </p>
              <p className="text-slate-400">
                The Express backend processes each scan strictly in request memory and returns the
                report. No server database stores user submissions, screenshots, emails, or scan
                history across requests.
              </p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <EyeOff className="h-5 w-5 text-cyan-400" />
              <CardTitle>What Browser Local History Stores vs Excludes</CardTitle>
            </div>
            <CardDescription>
              Automatic redaction scrubs sensitive secrets before saving to{' '}
              <code className="font-mono text-xs">localStorage</code>
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
            <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/[0.04] p-3.5 space-y-1.5">
              <p className="font-semibold text-emerald-300">Saved Locally Only</p>
              <ul className="space-y-1 text-slate-300 list-disc list-inside">
                <li>Scan ID &amp; timestamp</li>
                <li>Scan mode &amp; language</li>
                <li>Risk score &amp; classification</li>
                <li>Categories &amp; verification status</li>
                <li>Confidence &amp; redacted metadata</li>
              </ul>
            </div>
            <div className="rounded-xl border border-red-500/25 bg-red-500/[0.04] p-3.5 space-y-1.5">
              <p className="font-semibold text-red-300">Never Stored in localStorage</p>
              <ul className="space-y-1 text-slate-300 list-disc list-inside">
                <li>Original messages or chat text</li>
                <li>OTPs, PINs, CVVs, or passwords</li>
                <li>Full email contents or headers</li>
                <li>Uploaded screenshots or OCR text</li>
                <li>Email local-parts &amp; URL queries</li>
              </ul>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Third-Party API Usage */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-cyan-400" />
            <CardTitle>Third-Party Threat Intelligence &amp; AI API Disclosure</CardTitle>
          </div>
          <CardDescription>
            APIs are invoked server-side only when relevant to your selected scan mode and keys are
            never exposed to the browser
          </CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3.5 md:grid-cols-3 text-xs">
          <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-4 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-white">Google Gemini AI</span>
              <Badge variant="default">Text / Vision</Badge>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Evaluates message/email/screenshot scam tactics inside prompt-injection isolation
              boundaries. Screenshot uploads require explicit consent checkbox confirmation.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-4 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-white">URL Reputation Feeds</span>
              <Badge variant="secondary">URL / Link Checks</Badge>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Queries Google Safe Browsing v5, optional VirusTotal v3, PhishTank, and optional
              URLhaus solely on normalized public URLs. Private IPs/localhost are blocked and live
              destination pages are never crawled.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-4 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-white">Zero Cross-Leakage Rule</span>
              <Badge variant="safe">Private Content Protected</Badge>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Private emails, message bodies, and uploaded screenshots are never submitted to public
              VirusTotal URL scanners or third-party reputation feeds.
            </p>
          </div>
        </CardContent>
      </Card>

      {/* Preferences & Clear Controls */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-6">
          <CardHeader>
            <div className="flex items-center gap-2">
              <Languages className="h-5 w-5 text-cyan-400" />
              <CardTitle>Local Preferences</CardTitle>
            </div>
            <CardDescription>
              Saved in <code className="font-mono text-xs">scamshield.preferences.v1</code> inside
              this browser
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Preferred Explanation Language
              </p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                {LANGUAGE_OPTIONS.map((option) => (
                  <button
                    key={option.value}
                    type="button"
                    onClick={() => {
                      updatePreferences({ explanationLanguage: option.value });
                      setStatusMessage(`Default explanation language set to ${option.label}.`);
                    }}
                    className={`rounded-xl border p-3 text-left transition-colors ${
                      preferences.explanationLanguage === option.value
                        ? 'border-cyan-500/60 bg-blue-600/20 text-white'
                        : 'border-slate-800 bg-navy-950/70 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <p className="text-xs font-semibold">{option.label}</p>
                    <p className="mt-1 text-[11px] text-slate-400 leading-snug">
                      {option.description}
                    </p>
                  </button>
                ))}
              </div>
            </div>

            <label className="flex items-start gap-3 rounded-xl border border-slate-800 bg-navy-950/75 p-3.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={preferences.enableVirusTotalByDefault}
                onChange={(e) => {
                  updatePreferences({ enableVirusTotalByDefault: e.target.checked });
                  setStatusMessage(
                    `Default VirusTotal lookup ${e.target.checked ? 'enabled' : 'disabled'}.`
                  );
                }}
                className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-navy-900 accent-cyan-500"
              />
              <span>
                <strong className="text-white block">Enable VirusTotal v3 lookup by default</strong>
                Applies automatically when opening URL and Combined scanners (URLs only).
              </span>
            </label>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                resetPreferences();
                setStatusMessage('Browser preferences cleared and reset to English + default settings.');
              }}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Clear Preferences
            </Button>
          </CardContent>
        </Card>

        <Card className="lg:col-span-6">
          <CardHeader>
            <div className="flex items-center gap-2">
              <HardDrive className="h-5 w-5 text-cyan-400" />
              <CardTitle>Local Storage &amp; Data Retention Controls</CardTitle>
            </div>
            <CardDescription>
              Inspect and permanently erase data stored inside this browser
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 gap-3 text-center sm:grid-cols-3">
              <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-3">
                <p className="font-mono text-xl font-bold text-white">{historyRecords.length}</p>
                <p className="text-[11px] text-slate-400">Saved Scans</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-3">
                <p className="font-mono text-xl font-bold text-amber-300">
                  {communityReports.length}
                </p>
                <p className="text-[11px] text-slate-400">Unverified URLs</p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-3">
                <p className="font-mono text-xl font-bold text-cyan-300">
                  {formatBytes(estimatedStorageBytes)}
                </p>
                <p className="text-[11px] text-slate-400">Local Footprint</p>
              </div>
            </div>

            <div className="space-y-2.5 pt-1">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-navy-950/75 p-3">
                <div>
                  <p className="text-xs font-semibold text-white">Local Scan History</p>
                  <p className="text-[11px] text-slate-400">
                    Removes all saved scan summaries &amp; resets Dashboard charts to 0
                  </p>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={historyRecords.length === 0}
                  onClick={() => {
                    clearHistory();
                    setStatusMessage('Cleared all local scan history from browser storage.');
                  }}
                  className="border-red-500/40 text-red-300 hover:bg-red-500/15"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Clear History
                </Button>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-navy-950/75 p-3">
                <div>
                  <p className="text-xs font-semibold text-white">Anonymous URL Reports</p>
                  <p className="text-[11px] text-slate-400">
                    Removes UNVERIFIED URL submissions logged locally
                  </p>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={communityReports.length === 0}
                  onClick={() => {
                    clearCommunityReports();
                    setStatusMessage('Cleared all local UNVERIFIED community URL reports.');
                  }}
                  className="border-red-500/40 text-red-300 hover:bg-red-500/15"
                >
                  <Database className="h-3.5 w-3.5" />
                  Clear URL Reports
                </Button>
              </div>

              <div className="pt-2">
                <Button
                  type="button"
                  variant="destructive"
                  className="h-auto min-h-10 w-full whitespace-normal py-2.5 text-center leading-snug"
                  onClick={() => {
                    clearAllLocalData();
                    setStatusMessage(
                      'All ScamShield AI browser storage (scan history, community URL reports, and preferences) has been wiped.'
                    );
                  }}
                >
                  <Trash2 className="h-4 w-4 shrink-0" />
                  <span>Clear All Browser Data (History + Reports + Preferences)</span>
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
