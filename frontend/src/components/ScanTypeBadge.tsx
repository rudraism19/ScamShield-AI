import { Image, Layers, Link2, Mail, MessageSquareWarning } from 'lucide-react';
import type { ScanMode } from '@/types/scan.types';
import { cn } from '@/utils/cn';

const SCAN_MODE_META: Record<
  ScanMode,
  { label: string; icon: typeof MessageSquareWarning; accentClass: string }
> = {
  message: {
    label: 'Message',
    icon: MessageSquareWarning,
    accentClass: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/25',
  },
  url: {
    label: 'URL',
    icon: Link2,
    accentClass: 'text-blue-300 bg-blue-500/10 border-blue-500/25',
  },
  email: {
    label: 'Email',
    icon: Mail,
    accentClass: 'text-indigo-300 bg-indigo-500/10 border-indigo-500/25',
  },
  screenshot: {
    label: 'Screenshot',
    icon: Image,
    accentClass: 'text-sky-300 bg-sky-500/10 border-sky-500/25',
  },
  combined: {
    label: 'Combined',
    icon: Layers,
    accentClass: 'text-teal-300 bg-teal-500/10 border-teal-500/25',
  },
};

export function ScanTypeBadge({
  mode,
  className,
}: {
  mode: ScanMode;
  className?: string;
}) {
  const meta = SCAN_MODE_META[mode];
  const Icon = meta.icon;

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium',
        meta.accentClass,
        className
      )}
    >
      <Icon className="h-3.5 w-3.5" />
      <span>{meta.label}</span>
    </span>
  );
}
