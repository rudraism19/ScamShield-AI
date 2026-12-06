import { ArrowLeft, ShieldAlert } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';

export function NotFoundPage() {
  return (
    <div className="flex min-h-[70vh] flex-col items-center justify-center px-4 text-center">
      <div className="mb-4 rounded-2xl border border-cyan-500/30 bg-cyan-500/10 p-4 text-cyan-400">
        <ShieldAlert className="h-8 w-8" />
      </div>
      <p className="font-mono text-xs font-semibold uppercase tracking-widest text-cyan-400">
        Error 404
      </p>
      <h1 className="mt-2 text-2xl font-bold text-white sm:text-3xl">Route Not Found</h1>
      <p className="mt-2 max-w-md text-sm text-slate-400">
        The requested ScamShield AI page does not exist or has moved. Return to the scanner or
        dashboard workspace.
      </p>
      <div className="mt-6 flex flex-wrap justify-center gap-3">
        <Button variant="outline" asChild>
          <Link to="/">
            <ArrowLeft className="h-4 w-4" />
            Landing Page
          </Link>
        </Button>
        <Button asChild>
          <Link to="/dashboard">Open Dashboard</Link>
        </Button>
      </div>
    </div>
  );
}
