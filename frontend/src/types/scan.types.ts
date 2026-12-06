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
}

export interface EmailScanInput {
  mode: 'email';
  sender: string;
  subject: string;
  body: string;
}

export interface ScreenshotScanInput {
  mode: 'screenshot';
  fileName: string;
  mimeType: string;
  fileSizeBytes: number;
  previewUrl?: string;
  context?: string;
}

export type AnyScanInput =
  | MessageScanInput
  | UrlScanInput
  | EmailScanInput
  | ScreenshotScanInput;
