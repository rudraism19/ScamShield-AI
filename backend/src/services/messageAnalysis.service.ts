import { z } from 'zod';
import { env } from '../config/env.js';
import type {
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

export const messageAnalysisSchema = z
  .object({
    message: z
      .string()
      .trim()
      .min(10, 'Message must be at least 10 characters long')
      .max(5000, 'Message cannot exceed 5000 characters')
      .optional(),
    content: z
      .string()
      .trim()
      .min(10, 'Message must be at least 10 characters long')
      .max(5000, 'Message cannot exceed 5000 characters')
      .optional(),
    channel: z.string().trim().max(80).optional(),
    language: z.enum(['en', 'hi', 'hinglish']).optional().default('en'),
  })
  .refine((data) => Boolean(data.message || data.content), {
    message: 'Message text is required',
    path: ['message'],
  })
  .transform((data) => ({
    message: (data.message ?? data.content) as string,
    channel: data.channel,
    language: data.language,
  }));

export type MessageAnalysisInput = z.infer<typeof messageAnalysisSchema>;

export interface MessageAnalysisDeps {
  analyzeText?: typeof analyzeTextWithGemini;
  checkSafeBrowsing?: typeof checkUrlWithSafeBrowsing;
}

export async function analyzeMessage(
  input: MessageAnalysisInput,
  deps: MessageAnalysisDeps = {}
): Promise<UnifiedRiskReport> {
  const analyzeText = deps.analyzeText ?? analyzeTextWithGemini;
  const checkSafeBrowsing = deps.checkSafeBrowsing ?? checkUrlWithSafeBrowsing;
  const language = input.language ?? 'en';

  const socialSignals = analyzeSocialEngineeringText(input.message);
  const embeddedUrls = extractUrlsFromText(input.message);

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
      whereAppeared: 'Submitted message text',
    })
  );

  const deterministicEvidence: DeterministicEvidenceInput[] = socialSignals.evidence.map((ev) => ({
    id: ev.id,
    label: ev.label,
    value: ev.value,
    highlight: ev.highlight,
  }));

  if (input.channel) {
    deterministicEvidence.push({
      id: 'msg-channel',
      label: 'Source Channel',
      value: input.channel,
    });
  }

  let safeBrowsingResult: SafeBrowsingResult = {
    status: 'not_applicable',
    threats: [],
    message: 'No URLs embedded in message.',
  };

  if (embeddedUrls.length > 0) {
    for (let idx = 0; idx < embeddedUrls.length; idx += 1) {
      const urlStr = embeddedUrls[idx];
      deterministicEvidence.push({
        id: `msg-url-${idx + 1}`,
        label: 'Embedded URL',
        value: urlStr,
        highlight: true,
      });

      const parsed = parseAndValidateUrl(urlStr);
      const urlInspection = inspectUrlCharacteristics(parsed);
      for (const ind of urlInspection.indicators) {
        if (ind.status === 'detected') {
          deterministicFindings.push({
            id: `msg-${idx + 1}-${ind.id}`,
            category: ind.category,
            label: ind.label,
            severity: ind.severity,
            status: ind.status,
            detail: ind.detail,
            supportingEvidence: [urlStr],
            whereAppeared: `Embedded URL (${parsed.hostname})`,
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

  const geminiRes = await analyzeText({
    kind: 'message',
    untrustedContent: input.message,
    language,
    verifiedContext: {
      channel: input.channel ?? 'Unspecified',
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
    mode: 'message',
    deterministicFindings,
    deterministicEvidence,
    geminiData: geminiRes.data,
    geminiProvider: geminiRes.provider.model
      ? geminiRes.provider
      : { ...geminiRes.provider, model: env.GEMINI_MODEL },
    safeBrowsing: safeBrowsingResult,
    virusTotal: {
      status: 'not_applicable',
      message: 'VirusTotal is not queried for plain messages without dedicated URL scan.',
    },
    urlHaus: {
      status: 'not_applicable',
      threats: [],
      message: 'URLhaus is not queried for plain message scans.',
    },
    phishTank: {
      status: 'not_applicable',
      threats: [],
      message: 'PhishTank is not queried for plain message scans.',
    },
    reputationTargetUrl: embeddedUrls[0],
  });

  return buildUnifiedRiskReport({
    mode: 'message',
    language,
    targetPreview: truncatePreview(input.message, 110),
    aggregated,
    geminiData: geminiRes.data,
  });
}
