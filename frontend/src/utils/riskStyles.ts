import type {
  AnalysisVerdict,
  IndicatorSeverity,
  RiskCategory,
  ScanStatus,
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

export const VERDICT_STYLES: Record<
  AnalysisVerdict,
  { badgeClass: string; textClass: string; borderClass: string }
> = {
  likely_scam: {
    badgeClass: 'bg-red-600/20 text-red-200 border-red-500/50',
    textClass: 'text-red-400',
    borderClass: 'border-red-500/45',
  },
  suspicious: {
    badgeClass: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
    textClass: 'text-orange-400',
    borderClass: 'border-orange-500/35',
  },
  no_threats_detected: {
    badgeClass: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    textClass: 'text-emerald-400',
    borderClass: 'border-emerald-500/30',
  },
  inconclusive: {
    badgeClass: 'bg-cyan-500/15 text-cyan-200 border-cyan-500/35',
    textClass: 'text-cyan-300',
    borderClass: 'border-cyan-500/30',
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
