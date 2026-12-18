import type { ProviderRunStatus, VerificationStatus } from '../types';

const STYLES: Record<string, string> = {
  ok: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  Observed: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  'Independently corroborated': 'border-sky-500/40 bg-sky-500/10 text-sky-300',
  running: 'border-amber-500/40 bg-amber-500/10 text-amber-300 animate-pulse',
  Unverified: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  failed: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
  Contradicted: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
  empty: 'border-slate-600/50 bg-slate-800/60 text-slate-400',
  skipped: 'border-slate-600/50 bg-slate-800/60 text-slate-400',
  unavailable: 'border-slate-600/50 bg-slate-800/60 text-slate-400',
  Unavailable: 'border-slate-600/50 bg-slate-800/60 text-slate-400',
  not_configured: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
};

const LABEL: Record<string, string> = {
  ok: 'Succeeded',
  empty: 'No results',
  failed: 'Failed',
  unavailable: 'Unavailable',
  skipped: 'Skipped',
  not_configured: 'Not configured',
  running: 'Running…',
};

export function StatusPill({ status, detail }: { status: ProviderRunStatus | VerificationStatus | string; detail?: string }) {
  const cls = STYLES[status] || 'border-slate-600/50 bg-slate-800/60 text-slate-300';
  const text = LABEL[status] || status;
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${cls}`}>
      {text}
      {detail ? <span className="opacity-80">· {detail}</span> : null}
    </span>
  );
}
