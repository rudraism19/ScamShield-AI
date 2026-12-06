import type {
  FindingVerificationStatus,
  IndicatorSeverity,
  RiskCategory,
  RiskLevel,
  ScanStatus,
  VerificationStatus,
} from '@/types/scan.types';

export interface RiskVisualStyle {
  badgeClass: string;
  textClass: string;
  borderClass: string;
  bgTintClass: string;
  strokeColor: string;
  progressClass: string;
}

export const RISK_CATEGORY_STYLES: Record<RiskCategory, RiskVisualStyle> = {
  Safe: {
    badgeClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    textClass: 'text-emerald-400',
    borderClass: 'border-emerald-500/30',
    bgTintClass: 'bg-emerald-500/10',
    strokeColor: '#10B981',
    progressClass: 'bg-emerald-500',
  },
  Warning: {
    badgeClass: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
    textClass: 'text-orange-400',
    borderClass: 'border-orange-500/30',
    bgTintClass: 'bg-orange-500/10',
    strokeColor: '#F97316',
    progressClass: 'bg-orange-500',
  },
  'High Risk': {
    badgeClass: 'bg-red-500/15 text-red-300 border-red-500/35',
    textClass: 'text-red-400',
    borderClass: 'border-red-500/35',
    bgTintClass: 'bg-red-500/10',
    strokeColor: '#EF4444',
    progressClass: 'bg-red-500',
  },
  Critical: {
    badgeClass: 'bg-red-600/20 text-red-200 border-red-500/50',
    textClass: 'text-red-400',
    borderClass: 'border-red-500/50',
    bgTintClass: 'bg-red-500/15',
    strokeColor: '#DC2626',
    progressClass: 'bg-red-600',
  },
};

export const RISK_LEVEL_STYLES: Record<RiskLevel, RiskVisualStyle> = {
  LOW: {
    badgeClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    textClass: 'text-emerald-400',
    borderClass: 'border-emerald-500/30',
    bgTintClass: 'bg-emerald-500/10',
    strokeColor: '#10B981',
    progressClass: 'bg-emerald-500',
  },
  MODERATE: {
    badgeClass: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    textClass: 'text-amber-400',
    borderClass: 'border-amber-500/35',
    bgTintClass: 'bg-amber-500/10',
    strokeColor: '#F59E0B',
    progressClass: 'bg-amber-500',
  },
  HIGH: {
    badgeClass: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
    textClass: 'text-orange-400',
    borderClass: 'border-orange-500/40',
    bgTintClass: 'bg-orange-500/10',
    strokeColor: '#F97316',
    progressClass: 'bg-orange-500',
  },
  CRITICAL: {
    badgeClass: 'bg-red-600/20 text-red-200 border-red-500/50',
    textClass: 'text-red-400',
    borderClass: 'border-red-500/50',
    bgTintClass: 'bg-red-500/15',
    strokeColor: '#EF4444',
    progressClass: 'bg-red-500',
  },
};

export const VERIFICATION_STATUS_META: Record<
  VerificationStatus,
  { label: string; badgeClass: string }
> = {
  VERIFIED_THREAT: {
    label: 'Verified Threat',
    badgeClass: 'bg-red-600/20 text-red-200 border-red-500/50',
  },
  SUSPICIOUS_UNVERIFIED: {
    label: 'Suspicious (Unverified)',
    badgeClass: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  },
  NO_KNOWN_THREAT_FOUND: {
    label: 'No Known Threat Found',
    badgeClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  },
  INCONCLUSIVE: {
    label: 'Inconclusive',
    badgeClass: 'bg-cyan-500/15 text-cyan-200 border-cyan-500/35',
  },
};

export const FINDING_STATUS_META: Record<
  FindingVerificationStatus,
  { label: string; badgeClass: string; cardClass: string }
> = {
  CONFIRMED_THREAT: {
    label: 'Confirmed Threat',
    badgeClass: 'bg-red-600/25 text-red-200 border-red-500/60',
    cardClass: 'border-red-500/55 bg-red-500/[0.08]',
  },
  SUSPICIOUS_INDICATOR: {
    label: 'Suspicious Indicator',
    badgeClass: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
    cardClass: 'border-orange-500/35 bg-orange-500/[0.05]',
  },
  UNVERIFIED_CLAIM: {
    label: 'Unverified',
    badgeClass: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30',
    cardClass: 'border-slate-800/90 bg-navy-950/75',
  },
  NO_KNOWN_THREAT: {
    label: 'No Known Threat',
    badgeClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    cardClass: 'border-emerald-500/25 bg-emerald-500/[0.03]',
  },
  SOURCE_UNAVAILABLE: {
    label: 'Source Unavailable',
    badgeClass: 'bg-slate-700/40 text-slate-300 border-slate-600/50',
    cardClass: 'border-dashed border-slate-700/80 bg-navy-950/50',
  },
};

export const SEVERITY_STYLES: Record<IndicatorSeverity | 'info', string> = {
  info: 'bg-slate-700/40 text-slate-300 border-slate-600/40',
  low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  medium: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
  high: 'bg-red-500/15 text-red-300 border-red-500/35',
  critical: 'bg-red-600/25 text-red-200 border-red-500/50',
};

export const STATUS_STYLES: Record<ScanStatus, string> = {
  Completed: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  Flagged: 'bg-red-500/15 text-red-300 border-red-500/35',
  'Verified Safe': 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
};

export function getRiskCategoryFromScore(score: number): RiskCategory {
  if (score >= 80) return 'Critical';
  if (score >= 60) return 'High Risk';
  if (score >= 30) return 'Warning';
  return 'Safe';
}
