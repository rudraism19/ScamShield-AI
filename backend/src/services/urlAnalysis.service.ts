import { z } from 'zod';
import type {
  UnifiedRiskReport,
  VirusTotalResult,
} from '../types/analysis.types.js';
import {
  inspectUrlCharacteristics,
  parseAndValidateUrl,
} from '../utils/urlValidator.js';
import {
  aggregateEvidence,
  type DeterministicEvidenceInput,
  type DeterministicFindingInput,
} from './evidence.service.js';
import { analyzeTextWithGemini } from './gemini.service.js';
import { checkUrlWithPhishTank } from './phishTank.service.js';
import { buildUnifiedRiskReport } from './report.service.js';
import { checkUrlWithSafeBrowsing } from './safeBrowsing.service.js';
import { checkUrlWithUrlHaus } from './urlHaus.service.js';
import { checkUrlWithVirusTotal } from './virusTotal.service.js';

export const urlAnalysisSchema = z.object({
  url: z
    .string()
    .trim()
    .min(4, 'URL is required')
    .max(2048, 'URL exceeds maximum supported length'),
  context: z.string().trim().max(500).optional(),
  enableVirusTotal: z.boolean().optional().default(true),
  language: z.enum(['en', 'hi', 'hinglish']).optional().default('en'),
});

export type UrlAnalysisInput = z.infer<typeof urlAnalysisSchema>;

export interface UrlAnalysisDeps {
  checkSafeBrowsing?: typeof checkUrlWithSafeBrowsing;
  checkVirusTotal?: typeof checkUrlWithVirusTotal;
  checkUrlHaus?: typeof checkUrlWithUrlHaus;
  checkPhishTank?: typeof checkUrlWithPhishTank;
  analyzeText?: typeof analyzeTextWithGemini;
}

export async function analyzeUrl(
  input: UrlAnalysisInput,
  deps: UrlAnalysisDeps = {}
): Promise<UnifiedRiskReport> {
  const checkSafeBrowsing = deps.checkSafeBrowsing ?? checkUrlWithSafeBrowsing;
  const checkVirusTotal = deps.checkVirusTotal ?? checkUrlWithVirusTotal;
  const checkUrlHaus = deps.checkUrlHaus ?? checkUrlWithUrlHaus;
  const checkPhishTank = deps.checkPhishTank ?? checkUrlWithPhishTank;
  const analyzeText = deps.analyzeText ?? analyzeTextWithGemini;
  const language = input.language ?? 'en';

  const validated = parseAndValidateUrl(input.url);
  const { details, indicators: rawUrlIndicators } = inspectUrlCharacteristics(validated);

  const vtPromise: Promise<VirusTotalResult> = input.enableVirusTotal
    ? checkVirusTotal({
        normalizedUrl: validated.normalizedUrl,
        isPublicRoutable: validated.isPublicRoutable,
      })
    : Promise.resolve({
        status: 'skipped',
        message: 'VirusTotal check skipped for this request.',
      });

  const [safeBrowsingResult, virusTotalResult, urlHausResult, phishTankResult] =
    await Promise.all([
      checkSafeBrowsing({
        normalizedUrl: validated.normalizedUrl,
        isPublicRoutable: validated.isPublicRoutable,
      }),
      vtPromise,
      checkUrlHaus({
        normalizedUrl: validated.normalizedUrl,
        isPublicRoutable: validated.isPublicRoutable,
      }),
      checkPhishTank({
        normalizedUrl: validated.normalizedUrl,
        isPublicRoutable: validated.isPublicRoutable,
      }),
    ]);

  const deterministicFindings: DeterministicFindingInput[] = rawUrlIndicators.map((ind) => ({
    id: ind.id,
    category: ind.category,
    label: ind.label,
    severity: ind.severity,
    status: ind.status,
    detail: ind.detail,
    supportingEvidence: [validated.hostname, validated.normalizedUrl],
    whereAppeared: `Target URL (${validated.hostname})`,
  }));

  const deterministicEvidence: DeterministicEvidenceInput[] = [
    {
      id: 'url-normalized',
      label: 'Normalized URL',
      value: validated.normalizedUrl,
    },
    {
      id: 'url-hostname',
      label: 'Extracted Hostname',
      value: validated.hostname,
      highlight: details.suspiciousCharacteristics.length > 0,
    },
    {
      id: 'url-protocol',
      label: 'Protocol / TLD',
      value: `${validated.protocol.replace(':', '').toUpperCase()} / ${validated.tld ? `.${validated.tld}` : 'none'}`,
    },
  ];

  if (input.context) {
    deterministicEvidence.push({
      id: 'url-context',
      label: 'Submitted Context',
      value: input.context,
    });
  }

  const geminiRes = await analyzeText({
    kind: 'url',
    language,
    untrustedContent: `URL: ${validated.normalizedUrl}${input.context ? `\nEncounter context: ${input.context}` : ''}`,
    verifiedContext: {
      hostname: validated.hostname,
      protocol: validated.protocol,
      isPublicRoutable: validated.isPublicRoutable,
      suspiciousUrlCharacteristics: details.suspiciousCharacteristics,
      safeBrowsing: {
        status: safeBrowsingResult.status,
        threats: safeBrowsingResult.threats,
      },
      virusTotal: {
        status: virusTotalResult.status,
        stats: virusTotalResult.stats ?? null,
      },
      urlHaus: {
        status: urlHausResult.status,
        threats: urlHausResult.threats,
      },
      phishTank: {
        status: phishTankResult.status,
        threats: phishTankResult.threats,
      },
      instructionNote:
        'Distinguish clearly between suspicious structural traits and confirmed external threat-intelligence matches.',
    },
  });

  const aggregated = aggregateEvidence({
    mode: 'url',
    deterministicFindings,
    deterministicEvidence,
    geminiData: geminiRes.data,
    geminiProvider: geminiRes.provider,
    safeBrowsing: safeBrowsingResult,
    virusTotal: virusTotalResult,
    urlHaus: urlHausResult,
    phishTank: phishTankResult,
    reputationTargetUrl: validated.normalizedUrl,
  });

  return buildUnifiedRiskReport({
    mode: 'url',
    language,
    targetPreview: validated.normalizedUrl,
    aggregated,
    geminiData: geminiRes.data,
    urlDetails: details,
  });
}
