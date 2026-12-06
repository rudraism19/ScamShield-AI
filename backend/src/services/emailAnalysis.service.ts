import { simpleParser } from 'mailparser';
import { z } from 'zod';
import type {
  EmailInspectionDetails,
  SafeBrowsingResult,
  UnifiedRiskReport,
} from '../types/analysis.types.js';
import { truncatePreview } from '../utils/responseFormatter.js';
import { analyzeSocialEngineeringText } from '../utils/socialEngineeringDetector.js';
import {
  extractUrlsFromText,
  inspectUrlCharacteristics,
  parseAndValidateUrl,
} from '../utils/urlValidator.js';
import {
  aggregateEvidence,
  type DeterministicEvidenceInput,
  type DeterministicFindingInput,
} from './evidence.service.js';
import { analyzeTextWithGemini } from './gemini.service.js';
import { buildUnifiedRiskReport } from './report.service.js';
import { checkUrlWithSafeBrowsing } from './safeBrowsing.service.js';

export const emailAnalysisSchema = z
  .object({
    sender: z.string().trim().max(320).optional(),
    displayName: z.string().trim().max(200).optional(),
    replyTo: z.string().trim().max(320).optional(),
    subject: z.string().trim().max(400).optional(),
    body: z.string().trim().max(25000).optional(),
    rawEmail: z.string().trim().max(50000).optional(),
    language: z.enum(['en', 'hi', 'hinglish']).optional().default('en'),
  })
  .superRefine((data, ctx) => {
    if (data.rawEmail) {
      if (data.rawEmail.length < 15) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['rawEmail'],
          message: 'Raw email content must be at least 15 characters long',
        });
      }
      return;
    }

    if (!data.sender || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(data.sender)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['sender'],
        message: 'Please provide a valid sender email address',
      });
    }

    if (!data.subject || data.subject.length < 3) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['subject'],
        message: 'Email subject must be at least 3 characters long',
      });
    }

    if (!data.body || data.body.length < 15) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['body'],
        message: 'Email body must be at least 15 characters long',
      });
    }
  });

export type EmailAnalysisInput = z.infer<typeof emailAnalysisSchema>;

const BRAND_DOMAIN_HINTS: Array<{ keyword: string; expectedDomains: string[] }> = [
  { keyword: 'paypal', expectedDomains: ['paypal.com'] },
  { keyword: 'microsoft', expectedDomains: ['microsoft.com', 'microsoftonline.com', 'office.com'] },
  { keyword: 'apple', expectedDomains: ['apple.com', 'icloud.com'] },
  { keyword: 'amazon', expectedDomains: ['amazon.com', 'amazon.co.uk', 'amazon.in'] },
  { keyword: 'google', expectedDomains: ['google.com', 'accounts.google.com'] },
  { keyword: 'github', expectedDomains: ['github.com'] },
  { keyword: 'chase', expectedDomains: ['chase.com'] },
];

function extractDomain(emailAddress: string): string {
  const parts = emailAddress.trim().toLowerCase().split('@');
  return parts.length === 2 ? parts[1] : '';
}

function detectDisplayNameMismatch(displayName: string | undefined, senderDomain: string): {
  mismatch: boolean;
  reason?: string;
} {
  if (!displayName || !senderDomain) return { mismatch: false };
  const cleanName = displayName.trim();

  const embeddedEmail = cleanName.match(/[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (embeddedEmail?.[1] && embeddedEmail[1].toLowerCase() !== senderDomain) {
    return {
      mismatch: true,
      reason: `Display name contains email domain "${embeddedEmail[1]}" which differs from sender domain "${senderDomain}".`,
    };
  }

  const lowerName = cleanName.toLowerCase();
  for (const hint of BRAND_DOMAIN_HINTS) {
    if (lowerName.includes(hint.keyword)) {
      const matchesExpected = hint.expectedDomains.some(
        (d) => senderDomain === d || senderDomain.endsWith(`.${d}`)
      );
      if (!matchesExpected) {
        return {
          mismatch: true,
          reason: `Display name references "${hint.keyword}" while actual sender domain is "${senderDomain}".`,
        };
      }
    }
  }

  return { mismatch: false };
}

function looksLikeRawRfcEmail(text: string): boolean {
  return /^(from|subject|to|return-path|received|mime-version):/im.test(text);
}

export interface EmailAnalysisDeps {
  analyzeText?: typeof analyzeTextWithGemini;
  checkSafeBrowsing?: typeof checkUrlWithSafeBrowsing;
}

export async function analyzeEmail(
  input: EmailAnalysisInput,
  deps: EmailAnalysisDeps = {}
): Promise<UnifiedRiskReport> {
  const analyzeText = deps.analyzeText ?? analyzeTextWithGemini;
  const checkSafeBrowsing = deps.checkSafeBrowsing ?? checkUrlWithSafeBrowsing;
  const language = input.language ?? 'en';

  let senderAddress = input.sender ?? '';
  let displayName = input.displayName;
  let replyToAddress = input.replyTo;
  let subject = input.subject ?? '';
  let bodyText = input.body ?? '';
  let parsedFromEml = false;

  const rawSource = input.rawEmail || (input.body && looksLikeRawRfcEmail(input.body) ? input.body : '');
  if (rawSource) {
    const parsedMail = await simpleParser(rawSource);
    parsedFromEml = true;

    const fromEntry = parsedMail.from?.value?.[0];
    if (fromEntry?.address) senderAddress = fromEntry.address;
    if (fromEntry?.name && !displayName) displayName = fromEntry.name;

    const replyEntry = parsedMail.replyTo?.value?.[0];
    if (replyEntry?.address && !replyToAddress) replyToAddress = replyEntry.address;

    if (parsedMail.subject && !subject) subject = parsedMail.subject;
    const textBody =
      parsedMail.text?.trim() || (typeof parsedMail.html === 'string' ? parsedMail.html : '');
    if (textBody) bodyText = textBody;
  }

  const senderDomain = extractDomain(senderAddress);
  const replyToDomain = replyToAddress ? extractDomain(replyToAddress) : '';
  const replyToMismatch = Boolean(
    replyToAddress && replyToDomain && senderDomain && replyToDomain !== senderDomain
  );
  const displayMismatchCheck = detectDisplayNameMismatch(displayName, senderDomain);

  const combinedText = `${subject}\n${bodyText}`;
  const socialSignals = analyzeSocialEngineeringText(combinedText);
  const embeddedUrls = extractUrlsFromText(bodyText);

  const deterministicFindings: DeterministicFindingInput[] = socialSignals.indicators.map(
    (ind, idx) => ({
      id: ind.id,
      category: ind.category,
      label: ind.label,
      severity: ind.severity,
      status: ind.status,
      detail: ind.detail,
      supportingEvidence: socialSignals.evidence[idx]?.value
        ? [socialSignals.evidence[idx].value]
        : [],
      whereAppeared: 'Email subject / body text',
    })
  );

  const deterministicEvidence: DeterministicEvidenceInput[] = [
    ...socialSignals.evidence.map((ev) => ({
      id: ev.id,
      label: ev.label,
      value: ev.value,
      highlight: ev.highlight,
    })),
    {
      id: 'email-sender',
      label: 'Sender Address',
      value: displayName ? `${displayName} <${senderAddress}>` : senderAddress || 'Not provided',
      highlight: displayMismatchCheck.mismatch,
    },
    {
      id: 'email-subject',
      label: 'Subject Line',
      value: subject || '(No subject)',
    },
  ];

  if (displayMismatchCheck.mismatch && displayMismatchCheck.reason) {
    deterministicFindings.push({
      id: 'email-display-mismatch',
      category: 'impersonation',
      label: 'Sender Display-Name Mismatch',
      severity: 'high',
      status: 'detected',
      detail: displayMismatchCheck.reason,
      supportingEvidence: [`${displayName ?? ''} <${senderAddress}>`],
      whereAppeared: 'Email From header',
    });
  }

  if (replyToAddress) {
    deterministicEvidence.push({
      id: 'email-reply-to',
      label: 'Reply-To Address',
      value: replyToAddress,
      highlight: replyToMismatch,
    });

    if (replyToMismatch) {
      deterministicFindings.push({
        id: 'email-replyto-mismatch',
        category: 'impersonation',
        label: 'Reply-To Domain Mismatch',
        severity: 'high',
        status: 'detected',
        detail: `Reply-To domain "${replyToDomain}" differs from sender domain "${senderDomain}".`,
        supportingEvidence: [`Sender: ${senderAddress}`, `Reply-To: ${replyToAddress}`],
        whereAppeared: 'Email Reply-To header',
      });
    }
  }

  deterministicFindings.push({
    id: 'email-auth-unverified',
    category: 'authentication',
    label: 'SPF / DKIM / DMARC Verification',
    severity: 'info',
    status: 'unverified',
    detail:
      'SPF, DKIM, and DMARC cryptographic signatures cannot be verified from pasted email content.',
    supportingEvidence: ['Pasted email content lacks verifiable MTA cryptographic signatures'],
    whereAppeared: 'Email authentication headers',
  });

  let safeBrowsingResult: SafeBrowsingResult = {
    status: 'not_applicable',
    threats: [],
    message: 'No URLs extracted from email body.',
  };

  if (embeddedUrls.length > 0) {
    for (let idx = 0; idx < embeddedUrls.length; idx += 1) {
      const urlStr = embeddedUrls[idx];
      deterministicEvidence.push({
        id: `email-url-${idx + 1}`,
        label: 'Extracted Email Link',
        value: urlStr,
        highlight: true,
      });

      const parsed = parseAndValidateUrl(urlStr);
      const inspection = inspectUrlCharacteristics(parsed);
      for (const ind of inspection.indicators) {
        if (ind.status === 'detected') {
          deterministicFindings.push({
            id: `email-${idx + 1}-${ind.id}`,
            category: ind.category,
            label: ind.label,
            severity: ind.severity,
            status: ind.status,
            detail: ind.detail,
            supportingEvidence: [urlStr],
            whereAppeared: `Embedded URL in email (${parsed.hostname})`,
          });
        }
      }

      if (idx === 0) {
        safeBrowsingResult = await checkSafeBrowsing({
          normalizedUrl: parsed.normalizedUrl,
          isPublicRoutable: parsed.isPublicRoutable,
        });
      }
    }
  }

  const emailDetails: EmailInspectionDetails = {
    senderAddress: senderAddress || 'unknown',
    senderDomain: senderDomain || 'unknown',
    displayName,
    displayNameMismatch: displayMismatchCheck.mismatch,
    replyToAddress,
    replyToMismatch,
    subject,
    embeddedUrls,
    authenticationStatus: 'unverified_from_pasted_content',
    parsedFromEml,
  };

  const geminiRes = await analyzeText({
    kind: 'email',
    language,
    untrustedContent: `From: ${displayName ? `${displayName} <${senderAddress}>` : senderAddress}\nReply-To: ${replyToAddress ?? 'Not specified'}\nSubject: ${subject}\n\n${bodyText}`,
    verifiedContext: {
      senderAddress,
      senderDomain,
      displayNameMismatch: displayMismatchCheck.mismatch,
      replyToMismatch,
      authenticationStatus: 'SPF/DKIM/DMARC UNVERIFIED (pasted content only)',
      embeddedUrls,
      safeBrowsingStatus: safeBrowsingResult.status,
      safeBrowsingThreats: safeBrowsingResult.threats,
      deterministicSignals: deterministicFindings.map((i) => ({
        category: i.category,
        label: i.label,
        severity: i.severity,
      })),
    },
  });

  const aggregated = aggregateEvidence({
    mode: 'email',
    deterministicFindings,
    deterministicEvidence,
    geminiData: geminiRes.data,
    geminiProvider: geminiRes.provider,
    safeBrowsing: safeBrowsingResult,
    virusTotal: {
      status: 'not_applicable',
      message: 'Private email content is never transmitted to VirusTotal.',
    },
    urlHaus: {
      status: 'not_applicable',
      threats: [],
      message: 'URLhaus is not queried for private email content.',
    },
    phishTank: {
      status: 'not_applicable',
      threats: [],
      message: 'PhishTank is not queried for private email content.',
    },
    reputationTargetUrl: embeddedUrls[0],
  });

  return buildUnifiedRiskReport({
    mode: 'email',
    language,
    targetPreview: truncatePreview(`${senderAddress || 'Email'} — "${subject}"`, 110),
    aggregated,
    geminiData: geminiRes.data,
    emailDetails,
  });
}
