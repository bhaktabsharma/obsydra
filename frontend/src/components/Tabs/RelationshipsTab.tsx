import type { CorrelationResult, Finding } from '../../types';
import { IntelligenceGraph } from '../IntelligenceGraph';
import { StatusPill } from '../StatusPill';

interface Props {
  target: string;
  findings: Finding[];
  corr: CorrelationResult | null;
  onCorrelate: () => void;
}

export function RelationshipsTab({ target, findings, corr, onCorrelate }: Props) {
  return (
    <div className="space-y-4">
      <div className="glass-card flex flex-wrap items-center justify-between gap-2 rounded-xl p-4">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Evidence Correlation</h3>
          <p className="text-xs text-slate-400">
            Detects independent multi-provider corroboration and shared registrable domains (never treated as proof of ownership).
          </p>
        </div>
        <button
          onClick={onCorrelate}
          className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
        >
          Run / Refresh Correlation
        </button>
      </div>

      {corr && corr.links.length > 0 && (
        <div className="glass-card rounded-xl p-4">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Possible Relationships (Unconfirmed)
          </h3>
          <div className="space-y-2">
            {corr.links.map((l, idx) => (
              <div key={idx} className="flex items-center justify-between gap-3 border-b border-slate-800/70 pb-2 text-xs">
                <div>
                  <div className="text-slate-200">
                    {l.basis} <span className="text-slate-400">· {l.ids.length} findings</span>
                  </div>
                  <div className="text-slate-400">{l.note}</div>
                </div>
                <StatusPill status="Unverified" detail={l.confidence} />
              </div>
            ))}
          </div>
        </div>
      )}

      <IntelligenceGraph target={target} findings={findings} corr={corr} />
    </div>
  );
}
