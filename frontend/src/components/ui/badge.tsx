import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/utils/cn';

const badgeVariants = cva(
  'inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium transition-colors',
  {
    variants: {
      variant: {
        default: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
        secondary: 'border-slate-700 bg-slate-800/80 text-slate-300',
        destructive: 'border-red-500/40 bg-red-500/15 text-red-300',
        warning: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
        safe: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
        outline: 'border-slate-700 text-slate-200',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export { Badge, badgeVariants };
