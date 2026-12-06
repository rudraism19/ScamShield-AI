import type { ScanMode } from './api.types.js';

export type ExplanationLanguage = 'en' | 'hi' | 'hinglish';

export type RiskLevel = 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';

export type ConfidenceLevel = 'LOW' | 'MODERATE' | 'HIGH';

export type VerificationStatus =
  | 'VERIFIED_THREAT'
  | 'SUSPICIOUS_UNVERIFIED'
  | 'NO_KNOWN_THREAT_FOUND'
  | 'INCONCLUSIVE';

export type FindingVerificationStatus =
  | 'CONFIRMED_THREAT'
  | 'SUSPICIOUS_INDICATOR'
  | 'UNVERIFIED_CLAIM'
  | 'NO_KNOWN_THREAT'
  | 'SOURCE_UNAVAILABLE';

export type ThreatCategory =
  | 'Phishing'
  | 'Financial fraud'
  | 'Identity theft'
  | 'OTP theft'
  | 'Credential harvesting'
  | 'Fake job offers'
  | 'Advance-fee fraud'
  | 'Lottery scams'
  | 'Investment fraud indicators'
  | 'Brand impersonation'
  | 'Social engineering'
  | 'Malware distribution'
  | 'Suspicious but unclassified';

export type IndicatorCategory =
  | 'phishing'
  | 'urgency'
  | 'otp_theft'
  | 'credential_harvesting'
  | 'impersonation'
  | 'fake_offer'
  | 'fake_job'
  | 'advance_fee'
  | 'lottery_scam'
  | 'fake_scholarship'
  | 'investment_fraud'
  | 'unrealistic_discount'
  | 'financial_request'
  | 'url_structure'
  | 'reputation'
  | 'authentication'
  | 'social_engineering';

export type IndicatorSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type EvidenceSource =
  | 'deterministic'
  | 'gemini'
  | 'safe_browsing'
  | 'virustotal'
  | 'urlhaus'
  | 'phishtank';

export type RiskSignalBucket =
  | 'confirmed_malicious_url'
  | 'otp_or_credential_theft'
  | 'urgency_and_manipulation'
  | 'brand_impersonation'
  | 'fake_offers_and_rewards'
  | 'suspicious_domain_characteristics'
  | 'none';

export interface EvidenceFinding {
  id: string;
  source: EvidenceSource;
  corroboratedBy?: EvidenceSource[];
  category: IndicatorCategory;
  signalBucket: RiskSignalBucket;
  indicator: string;
  description: string;
  severity: IndicatorSeverity;
  verificationStatus: FindingVerificationStatus;
  supportingEvidence: string[];
  whereAppeared: string;
  highlight?: boolean;
}

export interface EvidenceCardItem {
  id: string;
  source: EvidenceSource;
  label: string;
  value: string;
  verificationStatus: FindingVerificationStatus;
  highlight?: boolean;
}

export type SourceAvailabilityStatus =
  | 'completed'
  | 'matched'
  | 'no_match'
  | 'pending'
  | 'not_found'
  | 'rate_limited'
  | 'timeout'
  | 'unavailable'
  | 'not_configured'
  | 'skipped'
  | 'error'
  | 'not_applicable';

export interface SourceStatusEntry {
  status: SourceAvailabilityStatus;
  message: string;
  model?: string;
  threats?: string[];
  stats?: VirusTotalStats;
}

export type GeminiProviderStatus =
  | 'completed'
  | 'unavailable'
  | 'rate_limited'
  | 'timeout'
  | 'error'
  | 'skipped'
  | 'not_applicable';

export interface GeminiProviderSummary {
  status: GeminiProviderStatus;
  model: string;
  message: string;
}

export type SafeBrowsingStatus =
  | 'matched'
  | 'no_match'
  | 'unavailable'
  | 'rate_limited'
  | 'skipped'
  | 'not_applicable';

export interface SafeBrowsingResult {
  status: SafeBrowsingStatus;
  threats: string[];
  cacheDuration?: string;
  message: string;
}

export type ReputationSourceStatus =
  | 'matched'
  | 'no_match'
  | 'unavailable'
  | 'rate_limited'
  | 'not_configured'
  | 'skipped'
  | 'not_applicable';

export interface ReputationSourceResult {
  status: ReputationSourceStatus;
  threats: string[];
  message: string;
}

export type VirusTotalStatus =
  | 'completed'
  | 'pending'
  | 'not_found'
  | 'rate_limited'
  | 'unavailable'
  | 'not_configured'
  | 'skipped'
  | 'not_applicable';

export interface VirusTotalStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout: number;
}

export interface VirusTotalResult {
  status: VirusTotalStatus;
  urlId?: string;
  analysisDate?: string;
  stats?: VirusTotalStats;
  message: string;
}

export interface UrlInspectionDetails {
  normalizedUrl: string;
  hostname: string;
  protocol: string;
  tld: string;
  isPublicRoutable: boolean;
  suspiciousCharacteristics: string[];
}

export interface EmailInspectionDetails {
  senderAddress: string;
  senderDomain: string;
  displayName?: string;
  displayNameMismatch: boolean;
  replyToAddress?: string;
  replyToMismatch: boolean;
  subject: string;
  embeddedUrls: string[];
  authenticationStatus: 'unverified_from_pasted_content';
  parsedFromEml: boolean;
}

export interface ScoreBreakdownItem {
  bucket: Exclude<RiskSignalBucket, 'none'>;
  label: string;
  points: number;
  maxWeight: number;
  matchedIndicators: string[];
}

export interface IndicatorExplanation {
  indicatorId: string;
  indicator: string;
  verificationStatus: FindingVerificationStatus;
  whatWasDetected: string;
  whereItAppeared: string;
  whySuspicious: string;
  supportingEvidence: string[];
  whatRemainsUncertain: string;
}

export interface ConfidenceAssessment {
  level: ConfidenceLevel;
  explanation: string;
  factors: {
    evidenceQuality: ConfidenceLevel;
    independentSourcesCount: number;
    availableSourcesCount: number;
    totalApplicableSources: number;
    agreement:
      | 'AGREE'
      | 'PARTIAL'
      | 'CONFLICTING'
      | 'SINGLE_SOURCE'
      | 'INSUFFICIENT_SOURCES';
    supportingEvidenceCount: number;
  };
}

export interface GeminiStructuredOutput {
  classification: 'likely_scam' | 'suspicious' | 'legitimate' | 'inconclusive';
  confidence: number;
  threatType: string;
  summary: string;
  explanation: string;
  detectedTactics: Array<{
    category: IndicatorCategory;
    label: string;
    severity: 'low' | 'medium' | 'high';
    detail: string;
  }>;
  evidenceQuotes: string[];
  recommendations: string[];
  extractedText?: string;
}

export interface UnifiedRiskReport {
  success: true;
  scanId: string;
  mode: ScanMode;
  language: ExplanationLanguage;
  analyzedAt: string;
  targetPreview: string;
  riskScore: number;
  riskLevel: RiskLevel;
  categories: ThreatCategory[];
  confidence: ConfidenceAssessment;
  verificationStatus: VerificationStatus;
  indicators: EvidenceFinding[];
  evidence: EvidenceCardItem[];
  indicatorExplanations: IndicatorExplanation[];
  summary: string;
  explanation: string;
  recommendations: string[];
  sourceStatuses: {
    deterministic: SourceStatusEntry;
    gemini: SourceStatusEntry;
    safeBrowsing: SourceStatusEntry;
    virusTotal: SourceStatusEntry;
    urlHaus: SourceStatusEntry;
    phishTank: SourceStatusEntry;
  };
  scoreBreakdown: ScoreBreakdownItem[];
  scoringMethodologyNote: string;
  extractedText?: string;
  urlDetails?: UrlInspectionDetails;
  emailDetails?: EmailInspectionDetails;
}

export type AnalysisVerdict =
  | 'likely_scam'
  | 'suspicious'
  | 'no_threats_detected'
  | 'inconclusive';

export interface AnalysisIndicator {
  id: string;
  category: IndicatorCategory;
  label: string;
  severity: IndicatorSeverity;
  status: 'detected' | 'clear' | 'unverified' | 'unavailable';
  source: 'deterministic' | 'gemini' | 'safe_browsing' | 'virustotal';
  detail: string;
}

export interface AnalysisEvidence {
  id: string;
  label: string;
  value: string;
  source: 'deterministic' | 'gemini' | 'safe_browsing' | 'virustotal';
  highlight?: boolean;
}

export interface AnalysisReport {
  analysisId: string;
  mode: ScanMode;
  analyzedAt: string;
  targetPreview: string;
  verdict: AnalysisVerdict;
  verdictLabel: string;
  threatType: string;
  confidence: number | null;
  summary: string;
  explanation: string;
  indicators: AnalysisIndicator[];
  evidence: AnalysisEvidence[];
  recommendations: string[];
  extractedText?: string;
  urlDetails?: UrlInspectionDetails;
  emailDetails?: EmailInspectionDetails;
  providers: {
    gemini: GeminiProviderSummary;
    safeBrowsing: SafeBrowsingResult;
    virusTotal: VirusTotalResult;
  };
}
