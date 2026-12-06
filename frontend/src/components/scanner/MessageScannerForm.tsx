import { useState, type FormEvent } from 'react';
import { Briefcase, Loader2, MessageSquareWarning, RotateCcw, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import type { MessageScanInput } from '@/types/scan.types';
import { validateMessageFields } from '@/utils/validators';

interface MessageScannerFormProps {
  isSubmitting: boolean;
  onSubmit: (payload: MessageScanInput) => Promise<void>;
}

const SAMPLE_THREAT_MESSAGE =
  'URGENT: Your bank account has been temporarily locked due to suspicious activity. Verify your PIN & OTP immediately at http://secure-bank-auth.top/unlock within 2 hours.';
const SAMPLE_JOB_SCAM_MESSAGE =
  'Congratulations! You are selected for a remote data entry clerk role paying $450 per day with no experience required. Message our HR manager on Telegram and pay a $95 refundable equipment fee to activate onboarding.';
const SAMPLE_SAFE_MESSAGE =
  'Hi Alex, reminder that our weekly engineering sync moved to 3:00 PM in Room 4B. See you there!';

export function MessageScannerForm({ isSubmitting, onSubmit }: MessageScannerFormProps) {
  const [channel, setChannel] = useState('SMS / Text Message');
  const [content, setContent] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const fieldErrors = validateMessageFields(content);
    if (Object.keys(fieldErrors).length > 0) {
      setErrors(fieldErrors);
      return;
    }

    setErrors({});
    await onSubmit({
      mode: 'message',
      content: content.trim(),
      channel: channel.trim() || undefined,
    });
  }

  return (
    <form onSubmit={handleSubmit} noValidate className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-slate-400">
          Paste SMS, WhatsApp, Telegram, job offers, or direct messages for live AI &amp; signal inspection.
        </span>
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isSubmitting}
            onClick={() => {
              setChannel('Inbound SMS (+1-833-xxx-4419)');
              setContent(SAMPLE_THREAT_MESSAGE);
              setErrors({});
            }}
          >
            <Sparkles className="h-3.5 w-3.5 text-orange-400" />
            Load Phishing Sample
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isSubmitting}
            onClick={() => {
              setChannel('WhatsApp / Recruiter DM');
              setContent(SAMPLE_JOB_SCAM_MESSAGE);
              setErrors({});
            }}
          >
            <Briefcase className="h-3.5 w-3.5 text-cyan-400" />
            Load Fake Job Sample
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isSubmitting}
            onClick={() => {
              setChannel('Slack / Team Chat');
              setContent(SAMPLE_SAFE_MESSAGE);
              setErrors({});
            }}
          >
            Load Safe Sample
          </Button>
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="msg-channel">Source Channel (Optional)</Label>
        <Input
          id="msg-channel"
          value={channel}
          onChange={(e) => setChannel(e.target.value)}
          placeholder="e.g., SMS, WhatsApp, Telegram, Instagram DM"
          maxLength={80}
          disabled={isSubmitting}
        />
      </div>

      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <Label htmlFor="msg-content">
            Message Content <span className="text-red-400">*</span>
          </Label>
          <span className="font-mono text-xs text-slate-500 tabular-nums">
            {content.length} / 5000
          </span>
        </div>
        <Textarea
          id="msg-content"
          rows={6}
          value={content}
          onChange={(e) => {
            setContent(e.target.value);
            if (errors.content) setErrors({});
          }}
          placeholder="Paste the exact message text you received..."
          aria-invalid={Boolean(errors.content)}
          disabled={isSubmitting}
          className={errors.content ? 'border-red-500/70 focus-visible:border-red-400' : undefined}
        />
        {errors.content && (
          <p role="alert" className="text-xs font-medium text-red-400">
            {errors.content}
          </p>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={isSubmitting || (!content && !errors.content)}
          onClick={() => {
            setContent('');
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
              Analyzing Message...
            </>
          ) : (
            <>
              <MessageSquareWarning className="h-4 w-4" />
              Scan Message
            </>
          )}
        </Button>
      </div>
    </form>
  );
}
