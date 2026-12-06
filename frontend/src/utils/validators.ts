export const ACCEPTED_SCREENSHOT_MIME_TYPES = [
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
] as const;

export const MAX_SCREENSHOT_BYTES = 10 * 1024 * 1024; // 10 MB

export function validateMessageFields(content: string): Record<string, string> {
  const errors: Record<string, string> = {};
  const trimmed = content.trim();

  if (!trimmed) {
    errors.content = 'Please paste the suspicious message text to scan.';
  } else if (trimmed.length < 10) {
    errors.content = 'Message must be at least 10 characters long for meaningful analysis.';
  } else if (trimmed.length > 5000) {
    errors.content = 'Message cannot exceed 5,000 characters.';
  }

  return errors;
}

export function validateUrlFields(rawUrl: string): Record<string, string> {
  const errors: Record<string, string> = {};
  const trimmed = rawUrl.trim();

  if (!trimmed) {
    errors.url = 'Please enter a URL to inspect.';
    return errors;
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      errors.url = 'Only http:// and https:// URLs are supported.';
    }
  } catch {
    errors.url = 'Enter a valid full URL including https:// or http:// (e.g. https://example.com).';
  }

  return errors;
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function validateEmailFields(
  sender: string,
  subject: string,
  body: string,
  options?: { replyTo?: string; rawEmail?: string; useRawMode?: boolean }
): Record<string, string> {
  const errors: Record<string, string> = {};

  if (options?.useRawMode) {
    const raw = (options.rawEmail ?? '').trim();
    if (!raw) {
      errors.rawEmail = 'Please paste raw email source or .eml headers and body.';
    } else if (raw.length < 15) {
      errors.rawEmail = 'Raw email content must be at least 15 characters long.';
    }
    return errors;
  }

  const trimmedSender = sender.trim();
  const trimmedSubject = subject.trim();
  const trimmedBody = body.trim();
  const trimmedReplyTo = (options?.replyTo ?? '').trim();

  if (!trimmedSender) {
    errors.sender = 'Sender email address is required.';
  } else if (!EMAIL_REGEX.test(trimmedSender)) {
    errors.sender = 'Please enter a valid sender email address (e.g. alert@domain.com).';
  }

  if (trimmedReplyTo && !EMAIL_REGEX.test(trimmedReplyTo)) {
    errors.replyTo = 'Please enter a valid Reply-To email address.';
  }

  if (!trimmedSubject) {
    errors.subject = 'Email subject line is required.';
  } else if (trimmedSubject.length < 3) {
    errors.subject = 'Subject must be at least 3 characters.';
  }

  if (!trimmedBody) {
    errors.body = 'Email body or header text is required.';
  } else if (trimmedBody.length < 15) {
    errors.body = 'Email body must be at least 15 characters.';
  }

  return errors;
}

export function validateScreenshotFile(
  file: { name: string; type: string; size: number } | null
): Record<string, string> {
  const errors: Record<string, string> = {};

  if (!file) {
    errors.file = 'Please upload a screenshot image (PNG, JPG, JPEG, or WEBP).';
    return errors;
  }

  const normalizedType = file.type.toLowerCase();
  const isAccepted = (ACCEPTED_SCREENSHOT_MIME_TYPES as readonly string[]).includes(normalizedType);

  if (!isAccepted) {
    errors.file = 'Unsupported file format. Please select a PNG, JPG, JPEG, or WEBP image.';
  } else if (file.size <= 0) {
    errors.file = 'The selected file appears to be empty.';
  } else if (file.size > MAX_SCREENSHOT_BYTES) {
    errors.file = 'Screenshot exceeds the 10 MB maximum file size.';
  }

  return errors;
}
