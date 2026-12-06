import { useState, type FormEvent } from 'react';
import { Link2, Loader2, RotateCcw, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import type { UrlScanInput } from '@/types/scan.types';
import { validateUrlFields } from '@/utils/validators';

interface UrlScannerFormProps {
  isSubmitting: boolean;
  onSubmit: (payload: UrlScanInput) => Promise<void>;
}

export function UrlScannerForm({ isSubmitting, onSubmit }: UrlScannerFormProps) {
  const [url, setUrl] = useState('');
  const [context, setContext] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});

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
    });
  }

  return (
    <form onSubmit={handleSubmit} noValidate className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-slate-400">
          Inspect suspicious links safely before clicking. Requires full http:// or https:// URL.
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
