import { useEffect, useState, type FormEvent } from 'react';
import { Link2, Loader2, RotateCcw, ShieldAlert, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { useScanStore } from '@/hooks/useScanStore';
import type { UrlScanInput } from '@/types/scan.types';
import { validateUrlFields } from '@/utils/validators';

interface UrlScannerFormProps {
  isSubmitting: boolean;
  onSubmit: (payload: UrlScanInput) => Promise<void>;
}

export function UrlScannerForm({ isSubmitting, onSubmit }: UrlScannerFormProps) {
  const { preferences } = useScanStore();
  const [url, setUrl] = useState('');
  const [context, setContext] = useState('');
  const [enableVirusTotal, setEnableVirusTotal] = useState(
    preferences.enableVirusTotalByDefault
  );
  const [errors, setErrors] = useState<Record<string, string>>({});

  useEffect(() => {
    setEnableVirusTotal(preferences.enableVirusTotalByDefault);
  }, [preferences.enableVirusTotalByDefault]);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const fieldErrors = validateUrlFields(url);
    if (Object.keys(fieldErrors).length > 0) {
      setErrors(fieldErrors);
      return;
    }

    setErrors({});
    await onSubmit({
      mode: 'url',
      url: url.trim(),
      context: context.trim() || undefined,
      enableVirusTotal,
    });
  }

  return (
    <form onSubmit={handleSubmit} noValidate className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-slate-400">
          Inspect suspicious links safely via deterministic URL checks, Safe Browsing v5, VirusTotal, and Gemini.
        </span>
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isSubmitting}
            onClick={() => {
              setUrl('https://login-micros0ft-support.com/oauth2/verify');
              setContext('Received inside a password-expiration alert SMS');
              setErrors({});
            }}
          >
            <Sparkles className="h-3.5 w-3.5 text-orange-400" />
            Load Lookalike URL
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isSubmitting}
            onClick={() => {
              setUrl('https://testsafebrowsing.appspot.com/s/phishing.html');
              setContext('Official Google Safe Browsing phishing test URL');
              setErrors({});
            }}
          >
            <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
            Safe Browsing Test URL
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isSubmitting}
            onClick={() => {
              setUrl('https://docs.github.com/en/authentication');
              setContext('Documentation reference link');
              setErrors({});
            }}
          >
            Load Safe URL
          </Button>
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="scan-url">
          Target URL <span className="text-red-400">*</span>
        </Label>
        <Input
          id="scan-url"
          type="url"
          value={url}
          onChange={(e) => {
            setUrl(e.target.value);
            if (errors.url) setErrors({});
          }}
          placeholder="https://example.com/login"
          aria-invalid={Boolean(errors.url)}
          disabled={isSubmitting}
          className={
            errors.url
              ? 'font-mono border-red-500/70 focus-visible:border-red-400'
              : 'font-mono'
          }
        />
        {errors.url && (
          <p role="alert" className="text-xs font-medium text-red-400">
            {errors.url}
          </p>
        )}
      </div>

      <div className="space-y-2">
        <Label htmlFor="url-context">Where Did You Encounter This Link? (Optional)</Label>
        <Textarea
          id="url-context"
          rows={3}
          value={context}
          onChange={(e) => setContext(e.target.value)}
          placeholder="e.g., Text message claiming a missed parcel fee, sponsored search ad, QR code..."
          maxLength={500}
          disabled={isSubmitting}
        />
      </div>

      <label className="flex items-start gap-2.5 rounded-lg border border-slate-800/80 bg-navy-950/60 px-3.5 py-2.5 text-xs text-slate-300 cursor-pointer">
        <input
          type="checkbox"
          checked={enableVirusTotal}
          onChange={(e) => setEnableVirusTotal(e.target.checked)}
          disabled={isSubmitting}
          className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-navy-900 accent-cyan-500"
        />
        <span>
          Include optional <strong className="text-white">VirusTotal</strong> URL reputation lookup
          (only queried if <code className="font-mono text-cyan-300">VIRUSTOTAL_API_KEY</code> is
          configured on the server).
        </span>
      </label>

      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={isSubmitting || (!url && !context && !errors.url)}
          onClick={() => {
            setUrl('');
            setContext('');
            setErrors({});
          }}
        >
          <RotateCcw className="h-3.5 w-3.5" />
          Clear
        </Button>

        <Button type="submit" size="lg" disabled={isSubmitting}>
          {isSubmitting ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              Inspecting URL...
            </>
          ) : (
            <>
              <Link2 className="h-4 w-4" />
              Scan URL
            </>
          )}
        </Button>
      </div>
    </form>
  );
}
