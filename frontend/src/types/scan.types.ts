export type ScanMode = 'message' | 'url' | 'email' | 'screenshot';

export type RiskCategory = 'Safe' | 'Warning' | 'High Risk' | 'Critical';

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

/**
 * Phase 2 Live Backend Analysis contract (no numeric risk scoring in Phase 2)
 */
export type AnalysisVerdict =
  | 'likely_scam'
  | 'suspicious'
  | 'no_threats_detected'
  | 'inconclusive';

export interface LiveAnalysisIndicator {
  id: string;
  category: string;
  label: string;
  severity: 'info' | 'low' | 'medium' | 'high';
  status: 'detected' | 'clear' | 'unverified' | 'unavailable';
  source: 'deterministic' | 'gemini' | 'safe_browsing' | 'virustotal';
  detail: string;
}

export interface LiveAnalysisEvidence {
  id: string;
  label: string;
  value: string;
  source: 'deterministic' | 'gemini' | 'safe_browsing' | 'virustotal';
  highlight?: boolean;
}

export interface GeminiProviderSummary {
  status:
    | 'completed'
    | 'unavailable'
    | 'rate_limited'
    | 'timeout'
    | 'error'
    | 'skipped'
    | 'not_applicable';
  model: string;
  message: string;
}

export interface SafeBrowsingResult {
  status:
    | 'matched'
    | 'no_match'
    | 'unavailable'
    | 'rate_limited'
    | 'skipped'
    | 'not_applicable';
  threats: string[];
  cacheDuration?: string;
  message: string;
}

export interface VirusTotalStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  timeout: number;
}

export interface VirusTotalResult {
  status:
    | 'completed'
    | 'pending'
    | 'not_found'
    | 'rate_limited'
    | 'unavailable'
    | 'not_configured'
    | 'skipped'
    | 'not_applicable';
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

export interface LiveAnalysisReport {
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
  indicators: LiveAnalysisIndicator[];
  evidence: LiveAnalysisEvidence[];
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
}

export interface UrlScanInput {
  mode: 'url';
  url: string;
  context?: string;
  enableVirusTotal?: boolean;
}

export interface EmailScanInput {
  mode: 'email';
  sender?: string;
  displayName?: string;
  replyTo?: string;
  subject?: string;
  body?: string;
  rawEmail?: string;
}

export interface ScreenshotScanInput {
  mode: 'screenshot';
  file: File;
  context?: string;
  consent: boolean;
}

export type AnyScanInput =
  | MessageScanInput
  | UrlScanInput
  | EmailScanInput
  | ScreenshotScanInput;
