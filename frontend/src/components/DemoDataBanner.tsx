import { Info } from 'lucide-react';
import { cn } from '@/utils/cn';

interface DemoDataBannerProps {
  context?: string;
  className?: string;
}

export function DemoDataBanner({
  context = 'Phase 1 Demonstration Mode: Displaying clearly labelled mock threat intelligence. Live AI and threat-feed APIs connect in upcoming phases.',
  className,
}: DemoDataBannerProps) {
  return (
    <div
      role="note"
      className={cn(
        'flex items-start gap-3 rounded-xl border border-cyan-500/25 bg-cyan-500/[0.07] px-4 py-3 text-xs sm:text-sm text-cyan-100/90',
        className
      )}
    >
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
      <div className="leading-relaxed">
        <span className="font-semibold text-cyan-300">Demonstration Data</span>
        <span className="mx-1.5 text-cyan-500/60">•</span>
        <span className="text-slate-300">{context}</span>
      </div>
    </div>
  );
}
