import { useState } from 'react';
import type { Finding, Investigation } from '../../types';
import { SEARCH_ENGINES, buildDorks, buildSpecialistTools } from '../../lib/dorks';
import { safeHref } from '../../lib/classify';

interface Props {
  inv: Investigation | null;
  findings: Finding[];
  onImportResults: (engine: string, rawLines: string) => void;
}

export function SearchResultsTab({ inv, findings, onImportResults }: Props) {
  const [engine, setEngine] = useState('Google');
  const [importText, setImportText] = useState('');

  const searchFindings = findings.filter((f) => ['srch', 'import', 'gdelt'].includes(f.provider));
  const ho = inv?.ho;

  return (
    <div className="space-y-4">
      {ho && (
        <div className="glass-card rounded-xl p-4">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Search Handoffs & Query Generator (Opens Selected Engine)
          </h3>
          <div className="space-y-2 text-xs">
            {buildDorks(ho.type, ho.value).map(([label, dork]) => (
              <div key={label} className="flex flex-wrap items-center gap-1.5">
                <span className="min-w-[140px] text-slate-400">{label}:</span>
                {SEARCH_ENGINES.map(([eng, prefix]) => (
                  <a
                    key={eng}
                    href={safeHref(prefix + encodeURIComponent(dork))}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] text-sky-300 hover:border-sky-500/40"
                  >
                    {eng}
                  </a>
                ))}
              </div>
            ))}
          </div>

          <div className="mt-3 border-t border-slate-800 pt-3">
            <span className="mr-2 text-xs text-slate-400">Specialist OSINT lookups:</span>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {buildSpecialistTools(ho.type, ho.value).map(([name, url]) => (
                <a
                  key={name}
                  href={safeHref(url)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="rounded-md border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-1 text-xs text-indigo-200 hover:bg-indigo-500/20"
                >
                  {name}
                </a>
              ))}
            </div>
          </div>
        </div>
      )}

      {inv && (
        <div className="glass-card rounded-xl p-4">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Import Results from Manual Search (Engines Without API)
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={engine}
              onChange={(e) => setEngine(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200"
            >
              {SEARCH_ENGINES.map(([n]) => (
                <option key={n} value={n}>{n}</option>
              ))}
              <option value="Other">Other</option>
            </select>
            <button
              onClick={() => {
                onImportResults(engine, importText);
                setImportText('');
              }}
              className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
            >
              Import Results
            </button>
          </div>
          <textarea
            rows={3}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            placeholder="One per line: Title | https://example.com/page  (or just the URL)"
            className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950/80 p-2.5 text-xs text-slate-200 placeholder-slate-500"
          />
        </div>
      )}

      <div className="glass-card rounded-xl p-4">
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
          Collected Web & News Results ({searchFindings.length})
        </h3>
        {searchFindings.length ? (
          <div className="space-y-2 text-xs">
            {searchFindings.map((f) => (
              <div key={f.id} className="rounded-lg border border-slate-800/80 bg-slate-900/60 p-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <a href={safeHref(f.url)} target="_blank" rel="noopener noreferrer" className="font-medium text-sky-300 hover:underline">
                    {f.value}
                  </a>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                    {f.source} · {f.status}
                  </span>
                </div>
                <div className="mt-1 text-[11px] text-slate-400">{f.why}</div>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-sm text-slate-400">No automated or imported search results yet.</p>
        )}
      </div>
    </div>
  );
}
