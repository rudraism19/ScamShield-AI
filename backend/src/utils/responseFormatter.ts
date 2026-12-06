import crypto from 'node:crypto';
import type { ScanMode } from '../types/api.types.js';
import type {
  AnalysisEvidence,
  AnalysisIndicator,
  AnalysisReport,
  AnalysisVerdict,
  EmailInspectionDetails,
  GeminiProviderSummary,
  GeminiStructuredOutput,
  SafeBrowsingResult,
  UrlInspectionDetails,
  VirusTotalResult,
} from '../types/analysis.types.js';

export function createAnalysisId(): string {
  return `ANL-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export function truncatePreview(text: string, maxLength = 120): string {
  const singleLine = text.replace(/\s+/g, ' ').trim();
  if (singleLine.length <= maxLength) return singleLine;
  return `${singleLine.slice(0, maxLength - 3)}...`;
}

const VERDICT_LABELS: Record<AnalysisVerdict, string> = {
  likely_scam: 'Likely Scam',
  suspicious: 'Suspicious Indicators',
  no_threats_detected: 'No Threats Detected',
  inconclusive: 'Inconclusive',
};

interface FormatReportParams {
  mode: ScanMode;
  targetPreview: string;
  deterministicIndicators: AnalysisIndicator[];
  deterministicEvidence: AnalysisEvidence[];
  geminiData: GeminiStructuredOutput | null;
  geminiProvider: GeminiProviderSummary;
  safeBrowsingProvider: SafeBrowsingResult;
  virusTotalProvider: VirusTotalResult;
  urlDetails?: UrlInspectionDetails;
  emailDetails?: EmailInspectionDetails;
  extractedText?: string;
}

function deriveVerdict(params: FormatReportParams): {
  verdict: AnalysisVerdict;
  threatType: string;
  confidence: number | null;
  summary: string;
  explanation: string;
  recommendations: string[];
} {
  const {
    mode,
    deterministicIndicators,
    geminiData,
    geminiProvider,
    safeBrowsingProvider,
    virusTotalProvider,
    urlDetails,
    emailDetails,
  } = params;

  const sbMatched = safeBrowsingProvider.status === 'matched' && safeBrowsingProvider.threats.length > 0;
  const vtMalicious = (virusTotalProvider.stats?.malicious ?? 0) > 0;
  const vtSuspicious = (virusTotalProvider.stats?.suspicious ?? 0) > 0;

  const highDetCount = deterministicIndicators.filter(
    (i) => i.status === 'detected' && i.severity === 'high'
  ).length;
  const medDetCount = deterministicIndicators.filter(
    (i) => i.status === 'detected' && i.severity === 'medium'
  ).length;

  // Confirmed reputation threat takes highest priority
  if (sbMatched || vtMalicious) {
    const sbList = safeBrowsingProvider.threats.join(', ');
    return {
      verdict: 'likely_scam',
      threatType:
        geminiData?.threatType ||
        (sbMatched ? `Confirmed Threat (${sbList})` : 'Malicious URL Reputation Match'),
      confidence: geminiData ? Math.max(geminiData.confidence, 90) : 92,
      summary:
        geminiData?.summary ||
        'External threat-intelligence lookup matched this URL against confirmed threat feeds.',
      explanation:
        geminiData?.explanation ||
        `Confirmed threat match returned by ${sbMatched ? `Google Safe Browsing v5 (${sbList})` : 'VirusTotal security vendors'}. Avoid visiting or submitting credentials to this URL.`,
      recommendations: geminiData?.recommendations.length
        ? geminiData.recommendations
        : [
            'Do not open this URL or enter any personal, banking, or login information.',
            'Block the domain or report the sender if received via email or SMS.',
          ],
    };
  }

  // Gemini structured verdict available
  if (geminiData && geminiProvider.status === 'completed') {
    let verdict: AnalysisVerdict =
      geminiData.classification === 'likely_scam'
        ? 'likely_scam'
        : geminiData.classification === 'suspicious'
          ? 'suspicious'
          : geminiData.classification === 'legitimate'
            ? 'no_threats_detected'
            : 'inconclusive';

    // Never declare completely clean if reputation API failed on URL mode or high deterministic signals fired
    if (
      verdict === 'no_threats_detected' &&
      (highDetCount > 0 || vtSuspicious || (emailDetails && (emailDetails.replyToMismatch || emailDetails.displayNameMismatch)))
    ) {
      verdict = 'suspicious';
    }

    if (
      verdict === 'no_threats_detected' &&
      mode === 'url' &&
      safeBrowsingProvider.status === 'unavailable'
    ) {
      verdict = 'inconclusive';
    }

    return {
      verdict,
      threatType: geminiData.threatType,
      confidence: geminiData.confidence,
      summary: geminiData.summary,
      explanation: geminiData.explanation,
      recommendations: geminiData.recommendations,
    };
  }

  // Fallback when Gemini is unavailable/unconfigured/rate-limited: be completely honest!
  if (highDetCount >= 1 || (emailDetails && emailDetails.replyToMismatch && medDetCount >= 1)) {
    return {
      verdict: 'suspicious',
      threatType: 'Deterministic Scam Indicators Detected (AI Unavailable)',
      confidence: null,
      summary: `AI model unavailable (${geminiProvider.message}). Deterministic inspection still flagged ${highDetCount} high-severity indicator(s).`,
      explanation:
        'Automated pattern checks detected high-risk indicators (such as credential/OTP solicitation, lookalike domain cues, or payment diversion signals). Full AI semantic explanation was unavailable during this request.',
      recommendations: [
        'Treat the artifact with caution and verify independently through an official channel.',
        'Configure or retry Gemini AI analysis for full contextual explanation.',
      ],
    };
  }

  if (medDetCount >= 1 || vtSuspicious || (urlDetails && urlDetails.suspiciousCharacteristics.length > 0)) {
    return {
      verdict: 'suspicious',
      threatType: 'Structural / Heuristic Characteristics Noted (AI Unavailable)',
      confidence: null,
      summary: `Notable characteristics detected; AI explanation unavailable (${geminiProvider.message}).`,
      explanation:
        'Deterministic checks observed structural or behavioral signals worth reviewing, while external AI analysis was unavailable. Note that unusual characteristics alone do not confirm malicious intent.',
      recommendations: [
        'Verify the sender or destination independently before acting.',
        'Check provider connectivity or API configuration for deeper analysis.',
      ],
    };
  }

  return {
    verdict: 'inconclusive',
    threatType: 'Analysis Inconclusive (External AI / Reputation Unavailable)',
    confidence: null,
    summary: `No deterministic red flags matched locally, but analysis is inconclusive because ${geminiProvider.message}`,
    explanation:
      'Without active AI semantic analysis (and Safe Browsing reputation for URLs), ScamShield AI refuses to falsely declare unverified content safe.',
    recommendations: [
      'Verify the source independently through official channels before trusting.',
      'Configure valid backend API keys (GEMINI_API_KEY, SAFE_BROWSING_API_KEY) to enable full inspection.',
    ],
  };
}

export function formatAnalysisReport(params: FormatReportParams): AnalysisReport {
  const verdictMeta = deriveVerdict(params);

  const geminiIndicators: AnalysisIndicator[] = (params.geminiData?.detectedTactics ?? []).map(
    (tactic, idx) => ({
      id: `gem-ind-${idx + 1}`,
      category: tactic.category,
      label: tactic.label,
      severity: tactic.severity,
      status: 'detected',
      source: 'gemini',
      detail: tactic.detail,
    })
  );

  const geminiEvidence: AnalysisEvidence[] = (params.geminiData?.evidenceQuotes ?? []).map(
    (quote, idx) => ({
      id: `gem-ev-${idx + 1}`,
      label: 'AI Observed Evidence',
      value: quote,
      source: 'gemini',
      highlight: verdictMeta.verdict === 'likely_scam' || verdictMeta.verdict === 'suspicious',
    })
  );

  return {
    analysisId: createAnalysisId(),
    mode: params.mode,
    analyzedAt: new Date().toISOString(),
    targetPreview: params.targetPreview,
    verdict: verdictMeta.verdict,
    verdictLabel: VERDICT_LABELS[verdictMeta.verdict],
    threatType: verdictMeta.threatType,
    confidence: verdictMeta.confidence,
    summary: verdictMeta.summary,
    explanation: verdictMeta.explanation,
    indicators: [...params.deterministicIndicators, ...geminiIndicators],
    evidence: [...params.deterministicEvidence, ...geminiEvidence],
    recommendations: verdictMeta.recommendations,
    ...(params.extractedText !== undefined ? { extractedText: params.extractedText } : {}),
    ...(params.urlDetails ? { urlDetails: params.urlDetails } : {}),
    ...(params.emailDetails ? { emailDetails: params.emailDetails } : {}),
    providers: {
      gemini: params.geminiProvider,
      safeBrowsing: params.safeBrowsingProvider,
      virusTotal: params.virusTotalProvider,
    },
  };
}
