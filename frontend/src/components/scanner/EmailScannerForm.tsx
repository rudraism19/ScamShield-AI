import { useState, type FormEvent } from 'react';
import { Loader2, Mail, RotateCcw, Sparkles } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import type { EmailScanInput } from '@/types/scan.types';
import { validateEmailFields } from '@/utils/validators';

interface EmailScannerFormProps {
  isSubmitting: boolean;
  onSubmit: (payload: EmailScanInput) => Promise<void>;
}

export function EmailScannerForm({ isSubmitting, onSubmit }: EmailScannerFormProps) {
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const fieldErrors = validateEmailFields(sender, subject, body);
    if (Object.keys(fieldErrors).length > 0) {
      setErrors(fieldErrors);
      return;
    }

    setErrors({});
    await onSubmit({
      mode: 'email',
      sender: sender.trim(),
      subject: subject.trim(),
      body: body.trim(),
    });
  }

  return (
    <form onSubmit={handleSubmit} noValidate className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-slate-400">
          Validate sender domain, subject urgency, and body content for phishing or invoice fraud.
        </span>
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isSubmitting}
            onClick={() => {
              setSender('billing@vendor-invoicing-desk.com');
              setSubject('RE: Urgent Wire Transfer Update for Invoice #9921');
              setBody(
                'Hello Finance Team, please immediately update our beneficiary bank account for today’s overdue invoice wire transfer. Confirm once payment is released.'
              );
              setErrors({});
            }}
          >
            <Sparkles className="h-3.5 w-3.5 text-orange-400" />
            Load BEC Sample
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={isSubmitting}
            onClick={() => {
              setSender('no-reply@github.com');
              setSubject('[GitHub] A new SSH public key was added to your account');
              setBody(
                'The following SSH key was added to your account. If you recognize this action, no further steps are needed. Otherwise review your security settings.'
              );
              setErrors({});
            }}
          >
            Load Safe Email
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="email-sender">
            Sender Address <span className="text-red-400">*</span>
          </Label>
          <Input
            id="email-sender"
            type="email"
            value={sender}
            onChange={(e) => {
              setSender(e.target.value);
              if (errors.sender) setErrors((prev) => ({ ...prev, sender: '' }));
            }}
            placeholder="sender@domain.com"
            aria-invalid={Boolean(errors.sender)}
            disabled={isSubmitting}
            className={errors.sender ? 'border-red-500/70 focus-visible:border-red-400' : undefined}
          />
          {errors.sender && (
            <p role="alert" className="text-xs font-medium text-red-400">
              {errors.sender}
            </p>
          )}
        </div>

        <div className="space-y-2">
          <Label htmlFor="email-subject">
            Subject Line <span className="text-red-400">*</span>
          </Label>
          <Input
            id="email-subject"
            value={subject}
            onChange={(e) => {
              setSubject(e.target.value);
              if (errors.subject) setErrors((prev) => ({ ...prev, subject: '' }));
            }}
            placeholder="e.g., Action Required: Account Verification"
            aria-invalid={Boolean(errors.subject)}
            disabled={isSubmitting}
            className={errors.subject ? 'border-red-500/70 focus-visible:border-red-400' : undefined}
          />
          {errors.subject && (
            <p role="alert" className="text-xs font-medium text-red-400">
              {errors.subject}
            </p>
          )}
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="email-body">
          Email Body / Header Snippet <span className="text-red-400">*</span>
        </Label>
        <Textarea
          id="email-body"
          rows={6}
          value={body}
          onChange={(e) => {
            setBody(e.target.value);
            if (errors.body) setErrors((prev) => ({ ...prev, body: '' }));
          }}
          placeholder="Paste the email text or raw header details..."
          aria-invalid={Boolean(errors.body)}
          disabled={isSubmitting}
          className={errors.body ? 'border-red-500/70 focus-visible:border-red-400' : undefined}
        />
        {errors.body && (
          <p role="alert" className="text-xs font-medium text-red-400">
            {errors.body}
          </p>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={isSubmitting || (!sender && !subject && !body)}
          onClick={() => {
            setSender('');
            setSubject('');
            setBody('');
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
              Analyzing Email...
            </>
          ) : (
            <>
              <Mail className="h-4 w-4" />
              Scan Email
            </>
          )}
        </Button>
      </div>
    </form>
  );
}
