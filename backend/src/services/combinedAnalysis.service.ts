import { simpleParser } from 'mailparser';
import { z } from 'zod';
import type {
  EmailInspectionDetails,
  ExplanationLanguage,
  ReputationSourceResult,
  SafeBrowsingResult,
  UnifiedRiskReport,
  UrlInspectionDetails,
  VirusTotalResult,
} from '../types/analysis.types.js';
import { AppError } from '../utils/AppError.js';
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
import {
  analyzeImageWithGemini,
  analyzeTextWithGemini,
  type GeminiExecutionResult,
} from './gemini.service.js';
import { checkUrlWithPhishTank } from './phishTank.service.js';
import { buildUnifiedRiskReport } from './report.service.js';
import { checkUrlWithSafeBrowsing } from './safeBrowsing.service.js';
import { checkUrlWithUrlHaus } from './urlHaus.service.js';
import { checkUrlWithVirusTotal } from './virusTotal.service.js';

export const combinedAnalysisSchema = z.object({
  message: z.string().trim().max(5000).optional(),
  url: z.string().trim().max(2048).optional(),
  email: z
    .object({
      sender: z.string().trim().max(320).optional(),
      displayName: z.string().trim().max(200).optional(),
      replyTo: z.string().trim().max(320).optional(),
      subject: z.string().trim().max(400).optional(),
      body: z.string().trim().max(25000).optional(),
      rawEmail: z.string().trim().max(50000).optional(),
    })
    .optional(),
  context: z.string().trim().max(500).optional(),
  enableVirusTotal: z.boolean().optional().default(true),
  language: z.enum(['en', 'hi', 'hinglish']).optional().default('en'),
});

export type CombinedAnalysisInput = z.infer<typeof combinedAnalysisSchema> & {
  file?: Express.Multer.File;
  consent?: boolean;
};

export interface CombinedAnalysisDeps {
  analyzeText?: typeof analyzeTextWithGemini;
  analyzeImage?: typeof analyzeImageWithGemini;
  checkSafeBrowsing?: typeof checkUrlWithSafeBrowsing;
  checkVirusTotal?: typeof checkUrlWithVirusTotal;
  checkUrlHaus?: typeof checkUrlWithUrlHaus;
  checkPhishTank?: typeof checkUrlWithPhishTank;
}

export async function analyzeCombined(
  input: CombinedAnalysisInput,
  deps: CombinedAnalysisDeps = {}
): Promise<UnifiedRiskReport> {
  const hasMessage = Boolean(input.message && input.message.trim().length > 0);
  const hasUrl = Boolean(input.url && input.url.trim().length > 0);
  const hasEmail = Boolean(
    input.email &&
      (input.email.rawEmail ||
        input.email.sender ||
        input.email.subject ||
        input.email.body)
  );
  const hasImage = Boolean(input.file);

  if (!hasMessage && !hasUrl && !hasEmail && !hasImage) {
    throw new AppError(
      'At least one artifact (message, url, email, or image) must be provided.',
      400,
      'VALIDATION_ERROR',
      [{ field: 'root', message: 'Provide message, url, email, or image to analyze.' }]
    );
  }

  const language: ExplanationLanguage = input.language ?? 'en';
  const analyzeText = deps.analyzeText ?? analyzeTextWithGemini;
  const analyzeImage = deps.analyzeImage ?? analyzeImageWithGemini;
  const checkSafeBrowsing = deps.checkSafeBrowsing ?? checkUrlWithSafeBrowsing;
  const checkVirusTotal = deps.checkVirusTotal ?? checkUrlWithVirusTotal;
  const checkUrlHaus = deps.checkUrlHaus ?? checkUrlWithUrlHaus;
  const checkPhishTank = deps.checkPhishTank ?? checkUrlWithPhishTank;

  const deterministicFindings: DeterministicFindingInput[] = [];
  const deterministicEvidence: DeterministicEvidenceInput[] = [];
  const untrustedChunks: string[] = [];
  const previewParts: string[] = [];

  // 1. Optional Message Module
  let messageUrls: string[] = [];
  if (hasMessage && input.message) {
    if (input.message.trim().length < 10) {
      throw new AppError('Message must be at least 10 characters long.', 400, 'VALIDATION_ERROR', [
        { field: 'message', message: 'Message must be at least 10 characters long.' },
      ]);
    }
    const msgSignals = analyzeSocialEngineeringText(input.message);
    msgSignals.indicators.forEach((ind, idx) => {
      deterministicFindings.push({
        id: `comb-msg-${ind.id}`,
        category: ind.category,
        label: ind.label,
        severity: ind.severity,
        status: ind.status,
        detail: ind.detail,
        supportingEvidence: msgSignals.evidence[idx]?.value ? [msgSignals.evidence[idx].value] : [],
        whereAppeared: 'Combined message input',
      });
    });
    msgSignals.evidence.forEach((ev) => {
      deterministicEvidence.push({
        id: `comb-msg-${ev.id}`,
        label: ev.label,
        value: ev.value,
        highlight: ev.highlight,
      });
    });
    messageUrls = extractUrlsFromText(input.message);
    untrustedChunks.push(`MESSAGE:\n${input.message}`);
    previewParts.push(truncatePreview(input.message, 55));
  }

  // 2. Optional Email Module
  let emailDetails: EmailInspectionDetails | undefined;
  let emailUrls: string[] = [];
  if (hasEmail && input.email) {
    let senderAddress = input.email.sender ?? '';
    let displayName = input.email.displayName;
    let replyToAddress = input.email.replyTo;
    let subject = input.email.subject ?? '';
    let bodyText = input.email.body ?? '';
    let parsedFromEml = false;

    if (input.email.rawEmail) {
      const parsedMail = await simpleParser(input.email.rawEmail);
      parsedFromEml = true;
      senderAddress = parsedMail.from?.value?.[0]?.address ?? senderAddress;
      displayName = displayName ?? parsedMail.from?.value?.[0]?.name;
      replyToAddress = replyToAddress ?? parsedMail.replyTo?.value?.[0]?.address;
      subject = subject || parsedMail.subject || '';
      bodyText =
        bodyText ||
        parsedMail.text?.trim() ||
        (typeof parsedMail.html === 'string' ? parsedMail.html : '');
    }

    const senderDomain = senderAddress.includes('@')
      ? senderAddress.split('@')[1].toLowerCase()
      : '';
    const replyToDomain =
      replyToAddress && replyToAddress.includes('@')
        ? replyToAddress.split('@')[1].toLowerCase()
        : '';
    const replyToMismatch = Boolean(
      replyToAddress && replyToDomain && senderDomain && replyToDomain !== senderDomain
    );
    const displayMismatch = Boolean(
      displayName &&
        senderDomain &&
        /@([a-z0-9.-]+)/i.test(displayName) &&
        !displayName.toLowerCase().includes(senderDomain)
    );

    const emailSignals = analyzeSocialEngineeringText(`${subject}\n${bodyText}`);
    emailSignals.indicators.forEach((ind, idx) => {
      deterministicFindings.push({
        id: `comb-email-${ind.id}`,
        category: ind.category,
        label: ind.label,
        severity: ind.severity,
        status: ind.status,
        detail: ind.detail,
        supportingEvidence: emailSignals.evidence[idx]?.value
          ? [emailSignals.evidence[idx].value]
          : [],
        whereAppeared: 'Combined email input',
      });
    });

    if (replyToMismatch) {
      deterministicFindings.push({
        id: 'comb-email-replyto',
        category: 'impersonation',
        label: 'Reply-To Domain Mismatch',
        severity: 'high',
        status: 'detected',
        detail: `Reply-To domain "${replyToDomain}" differs from sender domain "${senderDomain}".`,
        supportingEvidence: [senderAddress, replyToAddress ?? ''],
        whereAppeared: 'Email Reply-To header',
      });
    }

    deterministicFindings.push({
      id: 'comb-email-auth-unverified',
      category: 'authentication',
      label: 'SPF / DKIM / DMARC Verification',
      severity: 'info',
      status: 'unverified',
      detail:
        'SPF, DKIM, and DMARC cryptographic signatures cannot be verified from pasted email content.',
      whereAppeared: 'Email authentication headers',
    });

    emailUrls = extractUrlsFromText(bodyText);
    emailDetails = {
      senderAddress: senderAddress || 'unknown',
      senderDomain: senderDomain || 'unknown',
      displayName,
      displayNameMismatch: displayMismatch,
      replyToAddress,
      replyToMismatch,
      subject,
      embeddedUrls: emailUrls,
      authenticationStatus: 'unverified_from_pasted_content',
      parsedFromEml,
    };
    untrustedChunks.push(`EMAIL:\nFrom: ${senderAddress}\nSubject: ${subject}\n${bodyText}`);
    previewParts.push(`Email: ${senderAddress || subject}`);
  }

  // 3. Optional URL & Threat Intelligence Module (only invoked if URL provided or extracted)
  const targetUrlCandidate = (hasUrl ? input.url : undefined) ?? messageUrls[0] ?? emailUrls[0];
  let urlDetails: UrlInspectionDetails | undefined;

  let safeBrowsingResult: SafeBrowsingResult = {
    status: 'not_applicable',
    threats: [],
    message: 'No URL provided or extracted for external reputation lookup.',
  };
  let virusTotalResult: VirusTotalResult = {
    status: 'not_applicable',
    message: 'No URL provided or extracted for VirusTotal lookup.',
  };
  let urlHausResult: ReputationSourceResult = {
    status: 'not_applicable',
    threats: [],
    message: 'No URL provided or extracted for URLhaus lookup.',
  };
  let phishTankResult: ReputationSourceResult = {
    status: 'not_applicable',
    threats: [],
    message: 'No URL provided or extracted for PhishTank lookup.',
  };

  if (targetUrlCandidate) {
    const validatedUrl = parseAndValidateUrl(targetUrlCandidate);
    const inspection = inspectUrlCharacteristics(validatedUrl);
    urlDetails = inspection.details;

    inspection.indicators.forEach((ind) => {
      if (ind.status === 'detected') {
        deterministicFindings.push({
          id: `comb-url-${ind.id}`,
          category: ind.category,
          label: ind.label,
          severity: ind.severity,
          status: ind.status,
          detail: ind.detail,
          supportingEvidence: [validatedUrl.normalizedUrl],
          whereAppeared: `Target URL (${validatedUrl.hostname})`,
        });
      }
    });

    deterministicEvidence.push({
      id: 'comb-target-url',
      label: 'Inspected URL',
      value: validatedUrl.normalizedUrl,
      highlight: inspection.details.suspiciousCharacteristics.length > 0,
    });

    [safeBrowsingResult, virusTotalResult, urlHausResult, phishTankResult] = await Promise.all([
      checkSafeBrowsing({
        normalizedUrl: validatedUrl.normalizedUrl,
        isPublicRoutable: validatedUrl.isPublicRoutable,
      }),
      input.enableVirusTotal !== false
        ? checkVirusTotal({
            normalizedUrl: validatedUrl.normalizedUrl,
            isPublicRoutable: validatedUrl.isPublicRoutable,
          })
        : Promise.resolve<VirusTotalResult>({
            status: 'skipped',
            message: 'VirusTotal check skipped for this request.',
          }),
      checkUrlHaus({
        normalizedUrl: validatedUrl.normalizedUrl,
        isPublicRoutable: validatedUrl.isPublicRoutable,
      }),
      checkPhishTank({
        normalizedUrl: validatedUrl.normalizedUrl,
        isPublicRoutable: validatedUrl.isPublicRoutable,
      }),
    ]);

    untrustedChunks.push(`URL:\n${validatedUrl.normalizedUrl}`);
    if (!hasMessage && !hasEmail) {
      previewParts.push(validatedUrl.normalizedUrl);
    }
  }

  // 4. Optional Image OCR / Multimodal Module (only invoked if image file uploaded)
  let geminiRes: GeminiExecutionResult;
  let extractedText: string | undefined;

  if (hasImage && input.file) {
    previewParts.push(`Image: ${input.file.originalname}`);
    if (input.consent === false) {
      geminiRes = {
        data: null,
        provider: {
          status: 'skipped',
          model: 'none',
          message: 'User consent was withheld for screenshot transmission.',
        },
      };
      extractedText = '';
    } else {
      const normalizedMime = (
        input.file.mimetype.toLowerCase() === 'image/jpg'
          ? 'image/jpeg'
          : input.file.mimetype.toLowerCase()
      ) as 'image/png' | 'image/jpeg' | 'image/webp';

      geminiRes = await analyzeImage({
        buffer: input.file.buffer,
        mimeType: normalizedMime,
        context: [input.context, ...untrustedChunks].filter(Boolean).join('\n\n'),
        language,
      });
      extractedText = geminiRes.data?.extractedText?.trim() ?? '';
    }
  } else {
    geminiRes = await analyzeText({
      kind: 'combined',
      language,
      untrustedContent: untrustedChunks.join('\n\n'),
      verifiedContext: {
        activeModules: {
          message: hasMessage,
          email: hasEmail,
          url: Boolean(targetUrlCandidate),
          screenshot: false,
        },
        urlDetails: urlDetails ?? null,
        emailDetails: emailDetails ?? null,
        safeBrowsing: safeBrowsingResult,
        virusTotal: virusTotalResult.stats ?? virusTotalResult.status,
      },
    });
  }

  const aggregated = aggregateEvidence({
    mode: 'combined',
    deterministicFindings,
    deterministicEvidence,
    geminiData: geminiRes.data,
    geminiProvider: geminiRes.provider,
    safeBrowsing: safeBrowsingResult,
    virusTotal: virusTotalResult,
    urlHaus: urlHausResult,
    phishTank: phishTankResult,
    reputationTargetUrl: targetUrlCandidate,
  });

  return buildUnifiedRiskReport({
    mode: 'combined',
    language,
    targetPreview: previewParts.join(' | ') || 'Combined Inspection',
    aggregated,
    geminiData: geminiRes.data,
    ...(extractedText !== undefined ? { extractedText } : {}),
    urlDetails,
    emailDetails,
  });
}
