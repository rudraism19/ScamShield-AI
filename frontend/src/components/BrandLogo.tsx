import brandShieldIcon from '@/assets/brand-shield.svg';
import { cn } from '@/utils/cn';

interface BrandLogoProps {
  showTagline?: boolean;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export function BrandLogo({ showTagline = false, size = 'md', className }: BrandLogoProps) {
  const iconSize = size === 'sm' ? 'h-8 w-8' : size === 'lg' ? 'h-11 w-11' : 'h-9 w-9';
  const titleSize = size === 'sm' ? 'text-base' : size === 'lg' ? 'text-xl' : 'text-lg';

  return (
    <div className={cn('inline-flex items-center gap-3 select-none', className)}>
      <img
        src={brandShieldIcon}
        alt="ScamShield AI shield emblem"
        className={cn(iconSize, 'shrink-0')}
      />
      <div className="flex flex-col">
        <div className={cn('font-bold tracking-tight text-white leading-none', titleSize)}>
          ScamShield <span className="text-cyan-400">AI</span>
        </div>
        {showTagline && (
          <span className="mt-1 text-[11px] font-medium tracking-wide text-slate-400">
            Detect. Understand. Protect.
          </span>
        )}
      </div>
    </div>
  );
}
