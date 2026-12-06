import { AlertOctagon, AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { RiskLevel } from '@/types/scan.types';
import { cn } from '@/utils/cn';
import { RISK_LEVEL_STYLES } from '@/utils/riskStyles';

interface RiskBadgeProps {
  riskLevel: RiskLevel;
  score?: number;
  className?: string;
}

const LEVEL_ICONS = {
  LOW: CheckCircle2,
  MODERATE: AlertTriangle,
  HIGH: ShieldAlert,
  CRITICAL: AlertOctagon,
} as const;

export function RiskBadge({ riskLevel, score, className }: RiskBadgeProps) {
  const styles = RISK_LEVEL_STYLES[riskLevel];
  const Icon = LEVEL_ICONS[riskLevel];

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-tight',
        styles.badgeClass,
        className
      )}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{riskLevel}</span>
      {typeof score === 'number' && (
        <span className="font-mono tabular-nums opacity-85">({score})</span>
      )}
    </span>
  );
}
