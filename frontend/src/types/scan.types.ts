export type ScanMode = 'message' | 'url' | 'email' | 'screenshot' | 'combined';

export type ExplanationLanguage = 'en' | 'hi';

export type RiskCategory = 'Safe' | 'Warning' | 'High Risk' | 'Critical';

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

export type ScanStatus = 'Completed' | 'Flagged' | 'Verified Safe';

export type IndicatorSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface ThreatIndicator {
  id: string;
  label: string;
  severity: IndicatorSeverity;
  status: 'Detected' | 'Passed' | 'Review';
  summary: string;
}

export interface EvidenceItem {
  id: string;
  label: string;
  value: string;
  highlight?: boolean;
}

/**
 * Phase 1 Demonstration Data contract (used for mock dashboard/history records)
 */
export interface ScanResult {
  id: string;
  mode: ScanMode;
  targetPreview: string;
  submittedAt: string;
  status: ScanStatus;
  riskScore: number;
  riskCategory: RiskCategory;
  threatType: string;
  confidence: number;
  indicators: ThreatIndicator[];
  evidence: EvidenceItem[];
  explanation: string;
  recommendations: string[];
  isDemo: true;
}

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
 * Phase 3 Unified Live Risk Assessment Report contract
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

export interface RiskDistributionItem {
  category: RiskCategory;
  count: number;
  color: string;
}

export interface WeeklyTrendPoint {
  day: string;
  scans: number;
  threats: number;
}

export interface DashboardSummary {
  totalScans: number;
  threatsDetected: number;
  highRiskScans: number;
  averageConfidence: number;
  riskDistribution: RiskDistributionItem[];
  weeklyTrend: WeeklyTrendPoint[];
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
