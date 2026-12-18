import type { Finding, GapItem, Investigation, ProviderState } from '../../types';
import { PROVIDERS_META } from '../../lib/providers';
import { safeHref } from '../../lib/classify';
import { StatusPill } from '../StatusPill';

interface Props {
  inv: Investigation | null;
  findings: Finding[];
  providers: Record<string, ProviderState>;
  gaps: GapItem[] | null;
  hasBackend: boolean;
  onExpandGaps: () => void;
  onInvestigateValue: (val: string) => void;
}

export function OverviewTab({ inv, findings, providers, gaps, hasBackend, onExpandGaps, onInvestigateValue }: Props) {
  const entries = Object.entries(providers);
  const succeeded = entries.filter(([, s]) => s.status === 'ok').length;
  const empty = entries.filter(([, s]) => s.status === 'empty').length;
  const failed = entries.filter(([, s]) => s.status === 'failed').length;
  const running = entries.filter(([, s]) => s.status === 'running').length;

  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="glass-card rounded-xl p-4">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Investigation Summary</h3>
          {inv ? (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-lg font-semibold text-white">{inv.input}</span>
                {inv.types.map((t) => (
                  <span key={t} className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-xs text-sky-300">
                    {t}
                  </span>
                ))}
              </div>
              <p className="text-xs text-slate-400">
                Collected {inv.ts.slice(0, 19)}Z · <strong className="text-slate-200">{findings.length}</strong> findings · {inv.dup} duplicates removed
              </p>
              <div className="grid grid-cols-4 gap-2 pt-2 text-center">
                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
                  <div className="text-base font-semibold text-emerald-300">{succeeded}</div>
                  <div className="text-[11px] text-slate-400">Succeeded</div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
                  <div className="text-base font-semibold text-slate-300">{empty}</div>
                  <div className="text-[11px] text-slate-400">No results</div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
                  <div className="text-base font-semibold text-rose-300">{failed}</div>
                  <div className="text-[11px] text-slate-400">Failed</div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
                  <div className="text-base font-semibold text-amber-300">{running}</div>
                  <div className="text-[11px] text-slate-400">Running</div>
                </div>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-400">
              Enter a domain, IP, email, username, URL, company, or research query above, or upload an image/video in Media. Collection is passive and public-source only.
            </p>
          )}
        </div>

        <div className="glass-card rounded-xl p-4">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Real-Time Provider Coverage</h3>
          {entries.length ? (
            <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
              {entries.map(([id, st]) => (
                <div key={id} className="flex items-center justify-between gap-2 border-b border-slate-800/70 pb-1.5 text-xs">
                  <span className="text-slate-200">{PROVIDERS_META[id]?.name || id}</span>
                  <StatusPill
                    status={st.status}
                    detail={st.count != null && st.status === 'ok' ? `${st.count} new` : st.detail}
                  />
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-slate-400">No providers run yet for this session.</p>
          )}
        </div>
      </div>

      {inv?.suggestedDomains && inv.suggestedDomains.length > 0 && (
        <div className="glass-card rounded-xl p-4">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Related Domains (Wikidata Claims — Unverified)
          </h3>
          <div className="flex flex-wrap gap-2">
            {inv.suggestedDomains.map((d) => (
              <button
                key={d}
                onClick={() => onInvestigateValue(d)}
                className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-xs text-sky-200 hover:bg-sky-500/20"
              >
                Investigate {d}
              </button>
            ))}
          </div>
        </div>
      )}

      {gaps && gaps.length > 0 && (
        <div className="glass-card rounded-xl p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Coverage Gaps & Suggested Public-Source Searches
            </h3>
            {hasBackend && (
              <button
                onClick={onExpandGaps}
                className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
              >
                Run via configured search APIs (max 6)
              </button>
            )}
          </div>
          <div className="space-y-2.5">
            {gaps.map((g, idx) => (
              <div key={idx} className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-2.5">
                <div className="text-xs font-medium text-slate-200">
                  {g.category} <span className="font-normal text-slate-400">({g.reason})</span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {g.queries.map((q) => (
                    <a
                      key={q}
                      href={safeHref(`https://www.google.com/search?q=${encodeURIComponent(q)}`)}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="rounded-md border border-slate-700 bg-slate-800/70 px-2 py-0.5 text-[11px] text-sky-300 hover:border-sky-500/50"
                    >
                      {q}
                    </a>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
