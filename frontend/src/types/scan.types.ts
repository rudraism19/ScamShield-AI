export type ScanMode = 'message' | 'url' | 'email' | 'screenshot' | 'combined';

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

export type EvidenceSource =
  | 'deterministic'
  | 'gemini'
  | 'safe_browsing'
  | 'virustotal'
  | 'urlhaus'
  | 'phishtank';

export interface EvidenceFinding {
  id: string;
  source: EvidenceSource;
  corroboratedBy?: EvidenceSource[];
  category: string;
  signalBucket: string;
  indicator: string;
  description: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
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

export interface VirusTotalStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout: number;
}

export interface SourceStatusEntry {
  status:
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
  message: string;
  model?: string;
  threats?: string[];
  stats?: VirusTotalStats;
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

export interface RedactedEmailMetadata {
  senderDomain: string;
  displayNameMismatch: boolean;
  replyToMismatch: boolean;
  authenticationStatus: 'unverified_from_pasted_content';
  parsedFromEml: boolean;
}

export interface RedactedUrlMetadata {
  hostname: string;
  protocol: string;
  tld: string;
  isPublicRoutable: boolean;
  suspiciousCharacteristics: string[];
  sanitizedLocation: string;
}

export interface ScoreBreakdownItem {
  bucket: string;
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

/**
 * Live Unified Risk Assessment Report returned from Phase 3 backend endpoints.
 * Held only in active memory; sanitized before writing to browser localStorage.
 */
export interface LiveAnalysisReport {
  success: true;
  scanId: string;
  mode: ScanMode;
  language: ExplanationLanguage;
  analyzedAt: string;
  targetPreview: string;
  riskScore: number;
  riskLevel: RiskLevel;
  categories: string[];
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

/**
 * Privacy-first localStorage persisted report record.
 * Never retains raw messages, OTPs, passwords, full email contents, or screenshot OCR/images.
 */
export interface StoredScanRecord {
  schemaVersion: 1;
  scanId: string;
  analyzedAt: string;
  mode: ScanMode;
  language: ExplanationLanguage;
  redactedTargetLabel: string;
  riskScore: number;
  riskLevel: RiskLevel;
  categories: string[];
  verificationStatus: VerificationStatus;
  confidence: ConfidenceAssessment;
  indicators: EvidenceFinding[];
  evidence: EvidenceCardItem[];
  indicatorExplanations: IndicatorExplanation[];
  summary: string;
  explanation: string;
  recommendations: string[];
  sourceStatuses: LiveAnalysisReport['sourceStatuses'];
  scoreBreakdown: ScoreBreakdownItem[];
  scoringMethodologyNote: string;
  urlMetadata?: RedactedUrlMetadata;
  emailMetadata?: RedactedEmailMetadata;
}

export type AnyDisplayReport = LiveAnalysisReport | StoredScanRecord;

export interface LocalRiskDistributionItem {
  level: RiskLevel;
  label: string;
  count: number;
  color: string;
}

export interface ScanTypeDistributionItem {
  mode: ScanMode;
  label: string;
  count: number;
  highRiskOrConfirmed: number;
}

export interface DashboardSummary {
  totalScans: number;
  confirmedThreats: number;
  highRiskScans: number;
  suspiciousUnverified: number;
  averageRiskScore: number;
  riskDistribution: LocalRiskDistributionItem[];
  scanTypeDistribution: ScanTypeDistributionItem[];
}

export interface UserPreferences {
  schemaVersion: 1;
  explanationLanguage: ExplanationLanguage;
  enableVirusTotalByDefault: boolean;
  updatedAt: string;
}

export type CommunityUrlCategory =
  | 'Phishing'
  | 'Fake Offer / Store'
  | 'Impersonation'
  | 'Malware / APK'
  | 'Financial / UPI Scam'
  | 'Suspicious Other';

export interface CommunityUrlReport {
  id: string;
  url: string;
  hostname: string;
  category: CommunityUrlCategory;
  notes?: string;
  reportedAt: string;
  verificationStatus: 'UNVERIFIED';
  storageScope: 'browser_local_only';
}

export interface HistoryQueryFilters {
  query: string;
  mode: 'all' | ScanMode;
  riskLevel: 'all' | RiskLevel;
  verificationStatus: 'all' | VerificationStatus;
  sortBy: 'newest' | 'oldest' | 'highest_risk' | 'lowest_risk';
}

export interface MessageScanInput {
  mode: 'message';
  content: string;
  channel?: string;
  language?: ExplanationLanguage;
}

export interface UrlScanInput {
  mode: 'url';
  url: string;
  context?: string;
  enableVirusTotal?: boolean;
  language?: ExplanationLanguage;
}

export interface EmailScanInput {
  mode: 'email';
  sender?: string;
  displayName?: string;
  replyTo?: string;
  subject?: string;
  body?: string;
  rawEmail?: string;
  language?: ExplanationLanguage;
}

export interface ScreenshotScanInput {
  mode: 'screenshot';
  file: File;
  context?: string;
  consent: boolean;
  language?: ExplanationLanguage;
}

export interface CombinedScanInput {
  mode: 'combined';
  message?: string;
  url?: string;
  email?: {
    sender?: string;
    displayName?: string;
    replyTo?: string;
    subject?: string;
    body?: string;
    rawEmail?: string;
  };
  file?: File;
  consent?: boolean;
  enableVirusTotal?: boolean;
  language?: ExplanationLanguage;
}

export type AnyScanInput =
  | MessageScanInput
  | UrlScanInput
  | EmailScanInput
  | ScreenshotScanInput
  | CombinedScanInput;
