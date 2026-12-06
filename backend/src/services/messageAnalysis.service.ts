import { z } from 'zod';
import { env } from '../config/env.js';
import type {
  AnalysisEvidence,
  AnalysisIndicator,
  AnalysisReport,
  SafeBrowsingResult,
} from '../types/analysis.types.js';
import {
  formatAnalysisReport,
  truncatePreview,
} from '../utils/responseFormatter.js';
import { analyzeSocialEngineeringText } from '../utils/socialEngineeringDetector.js';
import {
  extractUrlsFromText,
  inspectUrlCharacteristics,
  parseAndValidateUrl,
} from '../utils/urlValidator.js';
import { analyzeTextWithGemini } from './gemini.service.js';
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
  })
  .refine((data) => Boolean(data.message || data.content), {
    message: 'Message text is required',
    path: ['message'],
  })
  .transform((data) => ({
    message: (data.message ?? data.content) as string,
    channel: data.channel,
  }));

export type MessageAnalysisInput = z.infer<typeof messageAnalysisSchema>;

export interface MessageAnalysisDeps {
  analyzeText?: typeof analyzeTextWithGemini;
  checkSafeBrowsing?: typeof checkUrlWithSafeBrowsing;
}

export async function analyzeMessage(
  input: MessageAnalysisInput,
  deps: MessageAnalysisDeps = {}
): Promise<AnalysisReport> {
  const analyzeText = deps.analyzeText ?? analyzeTextWithGemini;
  const checkSafeBrowsing = deps.checkSafeBrowsing ?? checkUrlWithSafeBrowsing;

  const socialSignals = analyzeSocialEngineeringText(input.message);
  const embeddedUrls = extractUrlsFromText(input.message);

  const deterministicIndicators: AnalysisIndicator[] = [...socialSignals.indicators];
  const deterministicEvidence: AnalysisEvidence[] = [...socialSignals.evidence];

  if (input.channel) {
    deterministicEvidence.push({
      id: 'msg-channel',
      label: 'Source Channel',
      value: input.channel,
      source: 'deterministic',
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
        source: 'deterministic',
        highlight: true,
      });

      const parsed = parseAndValidateUrl(urlStr);
      const urlInspection = inspectUrlCharacteristics(parsed);
      for (const ind of urlInspection.indicators) {
        if (ind.status === 'detected') {
          deterministicIndicators.push({
            ...ind,
            id: `msg-${idx + 1}-${ind.id}`,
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

    if (safeBrowsingResult.status === 'matched') {
      deterministicIndicators.push({
        id: 'msg-sb-match',
        category: 'reputation',
        label: 'Embedded URL Flagged by Safe Browsing v5',
        severity: 'high',
        status: 'detected',
        source: 'safe_browsing',
        detail: safeBrowsingResult.message,
      });
    } else if (safeBrowsingResult.status === 'unavailable' || safeBrowsingResult.status === 'rate_limited') {
      deterministicIndicators.push({
        id: 'msg-sb-unavailable',
        category: 'reputation',
        label: 'Safe Browsing v5 Check Unavailable',
        severity: 'info',
        status: 'unavailable',
        source: 'safe_browsing',
        detail: safeBrowsingResult.message,
      });
    }
  }

  const geminiRes = await analyzeText({
    kind: 'message',
    untrustedContent: input.message,
    verifiedContext: {
      channel: input.channel ?? 'Unspecified',
      embeddedUrls,
      safeBrowsingStatus: safeBrowsingResult.status,
      safeBrowsingThreats: safeBrowsingResult.threats,
      deterministicSignals: deterministicIndicators.map((i) => ({
        category: i.category,
        label: i.label,
        severity: i.severity,
      })),
    },
  });

  return formatAnalysisReport({
    mode: 'message',
    targetPreview: truncatePreview(input.message, 110),
    deterministicIndicators,
    deterministicEvidence,
    geminiData: geminiRes.data,
    geminiProvider: geminiRes.provider.model
      ? geminiRes.provider
      : { ...geminiRes.provider, model: env.GEMINI_MODEL },
    safeBrowsingProvider: safeBrowsingResult,
    virusTotalProvider: {
      status: 'not_applicable',
      message: 'VirusTotal URL check applies only to URL inspection mode.',
    },
  });
}
