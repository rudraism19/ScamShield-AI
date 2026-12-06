import crypto from 'node:crypto';
import { z } from 'zod';
import type {
  EmailInspectionDetails,
  ExplanationLanguage,
  GeminiStructuredOutput,
  UnifiedRiskReport,
  UrlInspectionDetails,
  VerificationStatus,
} from '../types/analysis.types.js';
import type { ScanMode } from '../types/api.types.js';
import { AppError } from '../utils/AppError.js';
import { classifyThreatCategories } from './classification.service.js';
import { assessConfidence } from './confidence.service.js';
import type { AggregatedEvidence } from './evidence.service.js';
import { generateExplanations } from './explanation.service.js';
import { generateRecommendations } from './recommendation.service.js';
import { calculateRiskScore, type RiskScoringWeights } from './riskScoring.service.js';

const sourceStatusEntrySchema = z.object({
  status: z.enum([
    'completed',
    'matched',
    'no_match',
    'pending',
    'not_found',
    'rate_limited',
    'timeout',
    'unavailable',
    'not_configured',
    'skipped',
    'error',
    'not_applicable',
  ]),
  message: z.string(),
  model: z.string().optional(),
  threats: z.array(z.string()).optional(),
  stats: z
    .object({
      malicious: z.number(),
      suspicious: z.number(),
      harmless: z.number(),
      undetected: z.number(),
      timeout: z.number(),
    })
    .optional(),
});

export const unifiedReportSchema = z.object({
  success: z.literal(true),
  scanId: z.string().min(1),
  mode: z.enum(['message', 'url', 'email', 'screenshot', 'combined']),
  language: z.enum(['en', 'hi', 'hinglish']),
  analyzedAt: z.string().min(1),
  targetPreview: z.string(),
  riskScore: z.number().int().min(0).max(100),
  riskLevel: z.enum(['LOW', 'MODERATE', 'HIGH', 'CRITICAL']),
  categories: z.array(
    z.enum([
      'Phishing',
      'Financial fraud',
      'Identity theft',
      'OTP theft',
      'Credential harvesting',
      'Fake job offers',
      'Advance-fee fraud',
      'Lottery scams',
      'Investment fraud indicators',
      'Brand impersonation',
      'Social engineering',
      'Malware distribution',
      'Suspicious but unclassified',
    ])
  ),
  confidence: z.object({
    level: z.enum(['LOW', 'MODERATE', 'HIGH']),
    explanation: z.string().min(1),
    factors: z.object({
      evidenceQuality: z.enum(['LOW', 'MODERATE', 'HIGH']),
      independentSourcesCount: z.number().int().nonnegative(),
      availableSourcesCount: z.number().int().nonnegative(),
      totalApplicableSources: z.number().int().nonnegative(),
      agreement: z.enum([
        'AGREE',
        'PARTIAL',
        'CONFLICTING',
        'SINGLE_SOURCE',
        'INSUFFICIENT_SOURCES',
      ]),
      supportingEvidenceCount: z.number().int().nonnegative(),
    }),
  }),
  verificationStatus: z.enum([
    'VERIFIED_THREAT',
    'SUSPICIOUS_UNVERIFIED',
    'NO_KNOWN_THREAT_FOUND',
    'INCONCLUSIVE',
  ]),
  indicators: z.array(
    z.object({
      id: z.string(),
      source: z.enum([
        'deterministic',
        'gemini',
        'safe_browsing',
        'virustotal',
        'urlhaus',
        'phishtank',
      ]),
      corroboratedBy: z
        .array(
          z.enum([
            'deterministic',
            'gemini',
            'safe_browsing',
            'virustotal',
            'urlhaus',
            'phishtank',
          ])
        )
        .optional(),
      category: z.string(),
      signalBucket: z.string(),
      indicator: z.string(),
      description: z.string(),
      severity: z.enum(['info', 'low', 'medium', 'high', 'critical']),
      verificationStatus: z.enum([
        'CONFIRMED_THREAT',
        'SUSPICIOUS_INDICATOR',
        'UNVERIFIED_CLAIM',
        'NO_KNOWN_THREAT',
        'SOURCE_UNAVAILABLE',
      ]),
      supportingEvidence: z.array(z.string()),
      whereAppeared: z.string(),
      highlight: z.boolean().optional(),
    })
  ),
  evidence: z.array(
    z.object({
      id: z.string(),
      source: z.enum([
        'deterministic',
        'gemini',
        'safe_browsing',
        'virustotal',
        'urlhaus',
        'phishtank',
      ]),
      label: z.string(),
      value: z.string(),
      verificationStatus: z.enum([
        'CONFIRMED_THREAT',
        'SUSPICIOUS_INDICATOR',
        'UNVERIFIED_CLAIM',
        'NO_KNOWN_THREAT',
        'SOURCE_UNAVAILABLE',
      ]),
      highlight: z.boolean().optional(),
    })
  ),
  indicatorExplanations: z.array(
    z.object({
      indicatorId: z.string(),
      indicator: z.string(),
      verificationStatus: z.enum([
        'CONFIRMED_THREAT',
        'SUSPICIOUS_INDICATOR',
        'UNVERIFIED_CLAIM',
        'NO_KNOWN_THREAT',
        'SOURCE_UNAVAILABLE',
      ]),
      whatWasDetected: z.string(),
      whereItAppeared: z.string(),
      whySuspicious: z.string(),
      supportingEvidence: z.array(z.string()),
      whatRemainsUncertain: z.string(),
    })
  ),
  summary: z.string().min(1),
  explanation: z.string().min(1),
  recommendations: z.array(z.string()).min(1),
  sourceStatuses: z.object({
    deterministic: sourceStatusEntrySchema,
    gemini: sourceStatusEntrySchema,
    safeBrowsing: sourceStatusEntrySchema,
    virusTotal: sourceStatusEntrySchema,
    urlHaus: sourceStatusEntrySchema,
    phishTank: sourceStatusEntrySchema,
  }),
  scoreBreakdown: z.array(
    z.object({
      bucket: z.string(),
      label: z.string(),
      points: z.number(),
      maxWeight: z.number(),
      matchedIndicators: z.array(z.string()),
    })
  ),
  scoringMethodologyNote: z.string().min(1),
  extractedText: z.string().optional(),
  urlDetails: z
    .object({
      normalizedUrl: z.string(),
      hostname: z.string(),
      protocol: z.string(),
      tld: z.string(),
      isPublicRoutable: z.boolean(),
      suspiciousCharacteristics: z.array(z.string()),
    })
    .optional(),
  emailDetails: z
    .object({
      senderAddress: z.string(),
      senderDomain: z.string(),
      displayName: z.string().optional(),
      displayNameMismatch: z.boolean(),
      replyToAddress: z.string().optional(),
      replyToMismatch: z.boolean(),
      subject: z.string(),
      embeddedUrls: z.array(z.string()),
      authenticationStatus: z.literal('unverified_from_pasted_content'),
      parsedFromEml: z.boolean(),
    })
    .optional(),
});

function deriveVerificationStatus(params: {
  aggregated: AggregatedEvidence;
  riskScore: number;
  mode: ScanMode;
}): VerificationStatus {
  const { aggregated, riskScore, mode } = params;

  if (aggregated.confirmedReputationMatch) {
    return 'VERIFIED_THREAT';
  }

  const hasSuspiciousIndicators = aggregated.findings.some(
    (f) => f.verificationStatus === 'SUSPICIOUS_INDICATOR'
  );

  if (hasSuspiciousIndicators || riskScore >= 25) {
    return 'SUSPICIOUS_UNVERIFIED';
  }

  const geminiDone = aggregated.sourceStatuses.gemini.status === 'completed';
  const sbFailed =
    mode === 'url' &&
    (aggregated.sourceStatuses.safeBrowsing.status === 'unavailable' ||
      aggregated.sourceStatuses.safeBrowsing.status === 'rate_limited');

  if (!geminiDone || sbFailed) {
    return 'INCONCLUSIVE';
  }

  return 'NO_KNOWN_THREAT_FOUND';
}

export function createScanId(): string {
  return `SCN-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export interface BuildUnifiedReportParams {
  mode: ScanMode;
  language: ExplanationLanguage;
  targetPreview: string;
  aggregated: AggregatedEvidence;
  geminiData: GeminiStructuredOutput | null;
  urlDetails?: UrlInspectionDetails;
  emailDetails?: EmailInspectionDetails;
  extractedText?: string;
  scoringWeights?: Partial<RiskScoringWeights>;
}

export function buildUnifiedRiskReport(params: BuildUnifiedReportParams): UnifiedRiskReport {
  const { aggregated, language } = params;

  const scoring = calculateRiskScore(aggregated.findings, {
    weights: params.scoringWeights,
    virusTotal:
      aggregated.sourceStatuses.virusTotal.status === 'completed'
        ? {
            status: 'completed',
            stats: aggregated.sourceStatuses.virusTotal.stats,
            message: aggregated.sourceStatuses.virusTotal.message,
          }
        : undefined,
  });

  const verificationStatus = deriveVerificationStatus({
    aggregated,
    riskScore: scoring.riskScore,
    mode: params.mode,
  });

  const categories = classifyThreatCategories({
    findings: aggregated.findings,
    riskLevel: scoring.riskLevel,
    safeBrowsing: {
      status: aggregated.sourceStatuses.safeBrowsing.status as
        | 'matched'
        | 'no_match'
        | 'unavailable'
        | 'rate_limited'
        | 'skipped'
        | 'not_applicable',
      threats: aggregated.sourceStatuses.safeBrowsing.threats ?? [],
      message: aggregated.sourceStatuses.safeBrowsing.message,
    },
  });

  const confidence = assessConfidence({
    aggregated,
    findings: aggregated.findings,
    language,
  });

  const narrative = generateExplanations({
    findings: aggregated.findings,
    aggregated,
    riskScore: scoring.riskScore,
    riskLevel: scoring.riskLevel,
    categories,
    verificationStatus,
    geminiData: params.geminiData,
    language,
  });

  const recommendations = generateRecommendations({
    categories,
    riskLevel: scoring.riskLevel,
    verificationStatus,
    geminiData: params.geminiData,
    language,
  });

  const reportPayload: UnifiedRiskReport = {
    success: true,
    scanId: createScanId(),
    mode: params.mode,
    language,
    analyzedAt: new Date().toISOString(),
    targetPreview: params.targetPreview,
    riskScore: scoring.riskScore,
    riskLevel: scoring.riskLevel,
    categories,
    confidence,
    verificationStatus,
    indicators: aggregated.findings,
    evidence: aggregated.evidenceCards,
    indicatorExplanations: narrative.indicatorExplanations,
    summary: narrative.summary,
    explanation: narrative.explanation,
    recommendations,
    sourceStatuses: aggregated.sourceStatuses,
    scoreBreakdown: scoring.scoreBreakdown,
    scoringMethodologyNote: scoring.scoringMethodologyNote,
    ...(params.extractedText !== undefined ? { extractedText: params.extractedText } : {}),
    ...(params.urlDetails ? { urlDetails: params.urlDetails } : {}),
    ...(params.emailDetails ? { emailDetails: params.emailDetails } : {}),
  };

  const validated = unifiedReportSchema.safeParse(reportPayload);
  if (!validated.success) {
    throw new AppError(
      'Generated risk report failed internal schema validation',
      500,
      'REPORT_VALIDATION_ERROR'
    );
  }

  return validated.data as UnifiedRiskReport;
}
