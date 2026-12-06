import type { RiskCategory, RiskLevel } from '@/types/scan.types';
import { cn } from '@/utils/cn';
import { RISK_CATEGORY_STYLES, RISK_LEVEL_STYLES } from '@/utils/riskStyles';

interface RiskGaugeProps {
  score: number;
  category?: RiskCategory;
  riskLevel?: RiskLevel;
  size?: number;
}

export function RiskGauge({ score, category, riskLevel, size = 156 }: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (clamped / 100) * circumference;

  const styles = riskLevel
    ? RISK_LEVEL_STYLES[riskLevel]
    : RISK_CATEGORY_STYLES[category ?? 'Safe'];
  const label = riskLevel ?? category ?? 'Safe';

  return (
    <div
      className="relative inline-flex items-center justify-center"
      style={{ width: size, height: size }}
      aria-label={`Risk score ${clamped} out of 100, classified as ${label}`}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke="rgba(30, 41, 59, 0.85)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke={styles.strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          className="transition-all duration-500 ease-out"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className={cn('font-mono text-3xl font-bold tabular-nums', styles.textClass)}>
          {clamped}
        </span>
        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
          / 100 Risk
        </span>
      </div>
    </div>
  );
}
