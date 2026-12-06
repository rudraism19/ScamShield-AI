import { useState, type FormEvent } from 'react';
import { Layers, Loader2, RotateCcw, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { useScanStore } from '@/hooks/useScanStore';
import type { CombinedScanInput } from '@/types/scan.types';
import { validateUrlFields } from '@/utils/validators';

interface CombinedScannerFormProps {
  isSubmitting: boolean;
  onSubmit: (payload: CombinedScanInput) => Promise<void>;
}

export function CombinedScannerForm({ isSubmitting, onSubmit }: CombinedScannerFormProps) {
  const { preferences } = useScanStore();
  const [message, setMessage] = useState('');
  const [url, setUrl] = useState('');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const hasMessage = message.trim().length > 0;
    const hasUrl = url.trim().length > 0;
    const hasEmail = Boolean(sender.trim() || subject.trim() || body.trim());

    if (!hasMessage && !hasUrl && !hasEmail) {
      setError('Provide at least one artifact (Message, URL, or Email) for combined risk assessment.');
      return;
    }

    if (hasMessage && message.trim().length < 10) {
      setError('Message must be at least 10 characters long when provided.');
      return;
    }

    if (hasUrl) {
      const urlErrs = validateUrlFields(url);
      if (urlErrs.url) {
        setError(urlErrs.url);
        return;
      }
    }

    setError(null);
    await onSubmit({
      mode: 'combined',
      message: hasMessage ? message.trim() : undefined,
      url: hasUrl ? url.trim() : undefined,
      email: hasEmail
        ? {
            sender: sender.trim() || undefined,
            subject: subject.trim() || undefined,
            body: body.trim() || undefined,
          }
        : undefined,
      enableVirusTotal: preferences.enableVirusTotalByDefault,
    });
  }

  return (
    <form onSubmit={handleSubmit} noValidate className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-slate-400">
          Correlate signals across message text, suspicious URLs, and email details in one unified risk score.
        </span>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={isSubmitting}
          onClick={() => {
            setMessage(
              'URGENT: Your payroll wallet is frozen. Share your OTP immediately to avoid permanent lockout.'
            );
            setUrl('https://testsafebrowsing.appspot.com/s/phishing.html');
            setSender('alerts@payroll-desk.top');
            setSubject('Action Required: Confirm Payroll PIN');
            setBody('Please verify your identity within 2 hours.');
            setError(null);
          }}
        >
          <Sparkles className="h-3.5 w-3.5 text-orange-400" />
          Load Multi-Signal Sample
        </Button>
      </div>

      <div className="space-y-2">
        <Label htmlFor="comb-message">Suspicious Message Snippet (Optional)</Label>
        <Textarea
          id="comb-message"
          rows={3}
          value={message}
          onChange={(e) => {
            setMessage(e.target.value);
            if (error) setError(null);
          }}
          placeholder="Paste SMS / chat message text..."
          disabled={isSubmitting}
        />
      </div>

      <div className="space-y-2">
        <Label htmlFor="comb-url">Related URL (Optional)</Label>
        <Input
          id="comb-url"
          type="url"
          value={url}
          onChange={(e) => {
            setUrl(e.target.value);
            if (error) setError(null);
          }}
          placeholder="https://example.com/verify"
          className="font-mono"
          disabled={isSubmitting}
        />
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="comb-sender">Email Sender (Optional)</Label>
          <Input
            id="comb-sender"
            type="email"
            value={sender}
            onChange={(e) => setSender(e.target.value)}
            placeholder="sender@domain.com"
            disabled={isSubmitting}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="comb-subject">Email Subject (Optional)</Label>
          <Input
            id="comb-subject"
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            placeholder="Subject line..."
            disabled={isSubmitting}
          />
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="comb-body">Email Body Snippet (Optional)</Label>
        <Textarea
          id="comb-body"
          rows={2}
          value={body}
          onChange={(e) => setBody(e.target.value)}
          placeholder="Paste email body..."
          disabled={isSubmitting}
        />
      </div>

      {error && (
        <p role="alert" className="text-xs font-medium text-red-400">
          {error}
        </p>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={isSubmitting || (!message && !url && !sender && !subject && !body)}
          onClick={() => {
            setMessage('');
            setUrl('');
            setSender('');
            setSubject('');
            setBody('');
            setError(null);
          }}
        >
          <RotateCcw className="h-3.5 w-3.5" />
          Clear
        </Button>

        <Button type="submit" size="lg" disabled={isSubmitting}>
          {isSubmitting ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              Running Combined Risk Engine...
            </>
          ) : (
            <>
              <Layers className="h-4 w-4" />
              Run Combined Scan
            </>
          )}
        </Button>
      </div>
    </form>
  );
}
