import { AlertOctagon, AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { RiskCategory } from '@/types/scan.types';
import { cn } from '@/utils/cn';
import { RISK_CATEGORY_STYLES } from '@/utils/riskStyles';

interface RiskBadgeProps {
  category: RiskCategory;
  score?: number;
  className?: string;
}

const CATEGORY_ICONS = {
  Safe: CheckCircle2,
  Warning: AlertTriangle,
  'High Risk': ShieldAlert,
  Critical: AlertOctagon,
} as const;

export function RiskBadge({ category, score, className }: RiskBadgeProps) {
  const styles = RISK_CATEGORY_STYLES[category];
  const Icon = CATEGORY_ICONS[category];

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-tight',
        styles.badgeClass,
        className
      )}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{category}</span>
      {typeof score === 'number' && (
        <span className="font-mono tabular-nums opacity-85">({score})</span>
      )}
    </span>
  );
}
