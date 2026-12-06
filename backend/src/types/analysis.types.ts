import type { ScanMode } from './api.types.js';

export type AnalysisVerdict =
  | 'likely_scam'
  | 'suspicious'
  | 'no_threats_detected'
  | 'inconclusive';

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

export type IndicatorSeverity = 'info' | 'low' | 'medium' | 'high';

export type IndicatorStatus = 'detected' | 'clear' | 'unverified' | 'unavailable';

export type EvidenceSource = 'deterministic' | 'gemini' | 'safe_browsing' | 'virustotal';

export interface AnalysisIndicator {
  id: string;
  category: IndicatorCategory;
  label: string;
  severity: IndicatorSeverity;
  status: IndicatorStatus;
  source: EvidenceSource;
  detail: string;
}

export interface AnalysisEvidence {
  id: string;
  label: string;
  value: string;
  source: EvidenceSource;
  highlight?: boolean;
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
