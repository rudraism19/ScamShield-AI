import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Flag,
  HardDrive,
  Info,
  Trash2,
} from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { useScanStore } from '@/hooks/useScanStore';
import { COMMUNITY_URL_CATEGORIES } from '@/services/communityReportService';
import type { CommunityUrlCategory } from '@/types/scan.types';
import { formatShortDate } from '@/utils/formatters';

export function CommunityReportPage() {
  const [searchParams] = useSearchParams();
  const {
    communityReports,
    communityDescriptor,
    submitCommunityUrl,
    deleteCommunityReport,
    clearCommunityReports,
  } = useScanStore();

  const [urlInput, setUrlInput] = useState(() => searchParams.get('url') ?? '');
  const [category, setCategory] = useState<CommunityUrlCategory>('Phishing');
  const [notes, setNotes] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [submittedId, setSubmittedId] = useState<string | null>(null);

  useEffect(() => {
    const paramUrl = searchParams.get('url');
    if (paramUrl) {
      setUrlInput(paramUrl);
    }
  }, [searchParams]);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setErrorMessage(null);
    setSubmittedId(null);

    try {
      const created = submitCommunityUrl({
        url: urlInput,
        category,
        notes: notes.trim() || undefined,
      });
      setSubmittedId(created.id);
      setUrlInput('');
      setNotes('');
    } catch (error) {
      setErrorMessage(
        error instanceof Error ? error.message : 'Unable to save suspicious URL report.'
      );
    }
  }

  return (
    <div className="space-y-6">
      <div
        role="note"
        className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/[0.08] px-4 py-3.5 text-xs sm:text-sm text-slate-200"
      >
        <div className="flex items-start gap-3">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div className="space-y-1">
            <p className="font-semibold text-amber-200">
              Anonymous Browser-Local URL Reporting — Submissions Marked UNVERIFIED
            </p>
            <p className="text-xs text-slate-300 leading-relaxed">
              {communityDescriptor.documentationNote} No account, login, or identity is required or
              recorded.
            </p>
          </div>
        </div>
        <Badge variant="warning" className="shrink-0">
          LOCAL ONLY • UNVERIFIED
        </Badge>
      </div>

      {submittedId && (
        <Alert variant="safe">
          <CheckCircle2 className="h-4 w-4" />
          <AlertTitle>Anonymous URL Report Saved Locally ({submittedId})</AlertTitle>
          <AlertDescription>
            Entry recorded in this browser&apos;s <code className="font-mono text-xs">localStorage</code>{' '}
            with status <strong>UNVERIFIED</strong>. It has not been uploaded to a global database.
          </AlertDescription>
        </Alert>
      )}

      {errorMessage && (
        <Alert variant="destructive">
          <AlertTriangle className="h-4 w-4" />
          <AlertTitle>Invalid URL Report</AlertTitle>
          <AlertDescription>{errorMessage}</AlertDescription>
        </Alert>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader>
            <div className="flex items-center gap-2">
              <Flag className="h-5 w-5 text-cyan-400" />
              <CardTitle>Report a Suspicious URL Anonymously</CardTitle>
            </div>
            <CardDescription>
              Log deceptive links locally for personal tracking. URL credentials and notes containing
              OTPs/emails are scrubbed automatically.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleSubmit} noValidate className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="community-url">
                  Suspicious URL <span className="text-red-400">*</span>
                </Label>
                <Input
                  id="community-url"
                  type="url"
                  value={urlInput}
                  onChange={(e) => {
                    setUrlInput(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  placeholder="https://suspicious-login.example/verify"
                  className="font-mono"
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="community-category">Suspected Category</Label>
                <Select
                  value={category}
                  onValueChange={(value) => setCategory(value as CommunityUrlCategory)}
                >
                  <SelectTrigger id="community-category">
                    <SelectValue placeholder="Select category" />
                  </SelectTrigger>
                  <SelectContent>
                    {COMMUNITY_URL_CATEGORIES.map((item) => (
                      <SelectItem key={item} value={item}>
                        {item}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label htmlFor="community-notes">
                  Anonymous Context Notes (Optional — avoid OTPs, passwords, or personal emails)
                </Label>
                <Textarea
                  id="community-notes"
                  rows={3}
                  maxLength={240}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="e.g., Impersonated courier SMS claiming an unpaid customs charge..."
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <span className="text-xs text-slate-400">
                  Saved strictly as <strong className="text-amber-300">UNVERIFIED</strong> in
                  browser storage.
                </span>
                <Button type="submit">
                  <Flag className="h-4 w-4" />
                  Submit Anonymous Report
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>

        <div className="lg:col-span-5 space-y-5">
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center gap-2 text-cyan-300">
                <Database className="h-5 w-5" />
                <CardTitle className="text-base">Documented Storage Adapter</CardTitle>
              </div>
            </CardHeader>
            <CardContent className="space-y-3 text-xs text-slate-300">
              <div className="rounded-xl border border-slate-800 bg-navy-950/75 p-3.5 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Active Adapter</span>
                  <span className="font-mono text-cyan-300">{communityDescriptor.adapterName}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Storage Key</span>
                  <span className="font-mono text-slate-200">{communityDescriptor.storageKey}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Persistence Scope</span>
                  <Badge variant="secondary">Browser Local Only</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Global Shared Database</span>
                  <Badge variant="outline">Not Connected (No Global Sync)</Badge>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Submission Status Tag</span>
                  <Badge variant="warning">{communityDescriptor.defaultVerificationStatus}</Badge>
                </div>
              </div>

              <div className="flex items-start gap-2 rounded-lg border border-slate-800/80 bg-navy-950/60 p-3 text-slate-400 leading-relaxed">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                <span>
                  Because ScamShield AI avoids central accounts or shared databases in Phase 4, user
                  submissions do not alter Google Safe Browsing, VirusTotal, or global blocklists.
                  To verify a link right now, inspect it in{' '}
                  <Link to="/scanner?mode=url" className="text-cyan-300 hover:underline">
                    URL Scanner
                  </Link>
                  .
                </span>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>

      {/* Locally Stored Unverified Reports List */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle>Locally Logged Suspicious URLs ({communityReports.length})</CardTitle>
              <CardDescription className="mt-1">
                Every entry below is stored strictly in this browser as UNVERIFIED
              </CardDescription>
            </div>
            {communityReports.length > 0 && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={clearCommunityReports}
                className="border-red-500/40 text-red-300 hover:bg-red-500/15"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Clear Local Reports
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {communityReports.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 bg-navy-950/60 py-10 px-4 text-center">
              <HardDrive className="mx-auto h-8 w-8 text-slate-600" />
              <p className="mt-2.5 text-sm font-medium text-slate-300">
                No local suspicious URL reports logged yet
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Submitted URLs appear here immediately as UNVERIFIED browser-local records.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {communityReports.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-col gap-3 rounded-xl border border-amber-500/30 bg-navy-950/75 p-4 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-cyan-300">
                        {item.id}
                      </span>
                      <Badge variant="warning">{item.verificationStatus}</Badge>
                      <Badge variant="secondary">{item.category}</Badge>
                      <span className="text-[11px] text-slate-400">
                        {formatShortDate(item.reportedAt)}
                      </span>
                    </div>
                    <p className="break-all font-mono text-xs sm:text-sm text-white">{item.url}</p>
                    {item.notes && <p className="text-xs text-slate-400">{item.notes}</p>}
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <Button variant="outline" size="sm" asChild>
                      <Link to="/scanner?mode=url">Check in Scanner</Link>
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={() => deleteCommunityReport(item.id)}
                      aria-label={`Delete local URL report ${item.id}`}
                      className="text-slate-400 hover:text-red-300"
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
