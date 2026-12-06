import { z } from 'zod';
import type {
  AnalysisEvidence,
  AnalysisIndicator,
  AnalysisReport,
  VirusTotalResult,
} from '../types/analysis.types.js';
import { formatAnalysisReport } from '../utils/responseFormatter.js';
import {
  inspectUrlCharacteristics,
  parseAndValidateUrl,
} from '../utils/urlValidator.js';
import { analyzeTextWithGemini } from './gemini.service.js';
import { checkUrlWithSafeBrowsing } from './safeBrowsing.service.js';
import { checkUrlWithVirusTotal } from './virusTotal.service.js';

export const urlAnalysisSchema = z.object({
  url: z
    .string()
    .trim()
    .min(4, 'URL is required')
    .max(2048, 'URL exceeds maximum supported length'),
  context: z.string().trim().max(500).optional(),
  enableVirusTotal: z.boolean().optional().default(true),
});

export type UrlAnalysisInput = z.infer<typeof urlAnalysisSchema>;

export interface UrlAnalysisDeps {
  checkSafeBrowsing?: typeof checkUrlWithSafeBrowsing;
  checkVirusTotal?: typeof checkUrlWithVirusTotal;
  analyzeText?: typeof analyzeTextWithGemini;
}

export async function analyzeUrl(
  input: UrlAnalysisInput,
  deps: UrlAnalysisDeps = {}
): Promise<AnalysisReport> {
  const checkSafeBrowsing = deps.checkSafeBrowsing ?? checkUrlWithSafeBrowsing;
  const checkVirusTotal = deps.checkVirusTotal ?? checkUrlWithVirusTotal;
  const analyzeText = deps.analyzeText ?? analyzeTextWithGemini;

  // Steps 1-4: Validate, parse, extract hostname, and run deterministic structural checks
  const validated = parseAndValidateUrl(input.url);
  const { details, indicators: deterministicIndicators } =
    inspectUrlCharacteristics(validated);

  // Steps 5-6: Query Safe Browsing v5 and optional VirusTotal v3 in parallel
  const vtPromise: Promise<VirusTotalResult> = input.enableVirusTotal
    ? checkVirusTotal({
        normalizedUrl: validated.normalizedUrl,
        isPublicRoutable: validated.isPublicRoutable,
      })
    : Promise.resolve({
        status: 'skipped',
        message: 'VirusTotal check skipped for this request.',
      });

  const [safeBrowsingResult, virusTotalResult] = await Promise.all([
    checkSafeBrowsing({
      normalizedUrl: validated.normalizedUrl,
      isPublicRoutable: validated.isPublicRoutable,
    }),
    vtPromise,
  ]);

  const indicators: AnalysisIndicator[] = [...deterministicIndicators];
  const evidence: AnalysisEvidence[] = [
    {
      id: 'url-normalized',
      label: 'Normalized URL',
      value: validated.normalizedUrl,
      source: 'deterministic',
    },
    {
      id: 'url-hostname',
      label: 'Extracted Hostname',
      value: validated.hostname,
      source: 'deterministic',
      highlight: details.suspiciousCharacteristics.length > 0,
    },
    {
      id: 'url-protocol',
      label: 'Protocol / TLD',
      value: `${validated.protocol.replace(':', '').toUpperCase()} / ${validated.tld ? `.${validated.tld}` : 'none'}`,
      source: 'deterministic',
    },
  ];

  if (input.context) {
    evidence.push({
      id: 'url-context',
      label: 'Submitted Context',
      value: input.context,
      source: 'deterministic',
    });
  }

  // Safe Browsing reputation indicator
  if (safeBrowsingResult.status === 'matched') {
    indicators.push({
      id: 'sb-matched',
      category: 'reputation',
      label: 'Google Safe Browsing v5 Threat Match',
      severity: 'high',
      status: 'detected',
      source: 'safe_browsing',
      detail: safeBrowsingResult.message,
    });
    evidence.push({
      id: 'ev-sb-match',
      label: 'Safe Browsing v5 Match',
      value: safeBrowsingResult.threats.join(', '),
      source: 'safe_browsing',
      highlight: true,
    });
  } else if (safeBrowsingResult.status === 'no_match') {
    indicators.push({
      id: 'sb-clear',
      category: 'reputation',
      label: 'Google Safe Browsing v5 Check',
      severity: 'info',
      status: 'clear',
      source: 'safe_browsing',
      detail: safeBrowsingResult.message,
    });
  } else {
    indicators.push({
      id: 'sb-unavailable',
      category: 'reputation',
      label: 'Google Safe Browsing v5 Status',
      severity: 'info',
      status: 'unavailable',
      source: 'safe_browsing',
      detail: safeBrowsingResult.message,
    });
  }

  // VirusTotal reputation indicator
  if (virusTotalResult.status === 'completed' && virusTotalResult.stats) {
    const { malicious, suspicious, harmless, undetected } = virusTotalResult.stats;
    indicators.push({
      id: 'vt-report',
      category: 'reputation',
      label: 'VirusTotal Vendor Consensus',
      severity: malicious > 0 ? 'high' : suspicious > 0 ? 'medium' : 'info',
      status: malicious > 0 || suspicious > 0 ? 'detected' : 'clear',
      source: 'virustotal',
      detail: virusTotalResult.message,
    });
    evidence.push({
      id: 'ev-vt-stats',
      label: 'VirusTotal Engines',
      value: `${malicious} malicious • ${suspicious} suspicious • ${harmless} harmless • ${undetected} undetected`,
      source: 'virustotal',
      highlight: malicious > 0 || suspicious > 0,
    });
  } else if (virusTotalResult.status !== 'not_configured') {
    indicators.push({
      id: 'vt-status',
      category: 'reputation',
      label: 'VirusTotal Status',
      severity: 'info',
      status: virusTotalResult.status === 'pending' ? 'unverified' : 'unavailable',
      source: 'virustotal',
      detail: virusTotalResult.message,
    });
  }

  // Step 7: Send verified deterministic & reputation evidence to Gemini for explanation
  const geminiRes = await analyzeText({
    kind: 'url',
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
      instructionNote:
        'Distinguish clearly between suspicious structural traits and confirmed external threat-intelligence matches.',
    },
  });

  // Step 8: Return structured report
  return formatAnalysisReport({
    mode: 'url',
    targetPreview: validated.normalizedUrl,
    deterministicIndicators: indicators,
    deterministicEvidence: evidence,
    geminiData: geminiRes.data,
    geminiProvider: geminiRes.provider,
    safeBrowsingProvider: safeBrowsingResult,
    virusTotalProvider: virusTotalResult,
    urlDetails: details,
  });
}
