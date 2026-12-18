import { useMemo, useState } from 'react';
import type { Finding, VerificationStatus } from '../../types';
import { safeHref } from '../../lib/classify';

interface Props {
  target: string;
  findings: Finding[];
  onStatusChange: (id: string, status: VerificationStatus) => void;
  onDelete: (id: string) => void;
  onCorrelate: () => void;
}

const STATUS_OPTIONS: VerificationStatus[] = [
  'Observed',
  'Independently corroborated',
  'Unverified',
  'Contradicted',
  'Unavailable',
];

export function FindingsTab({ target, findings, onStatusChange, onDelete, onCorrelate }: Props) {
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (!q) return true;
      return `${f.type} ${f.value} ${f.source} ${f.provider}`.toLowerCase().includes(q);
    });
  }, [findings, query, statusFilter]);

  return (
    <div className="glass-card rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Findings & Provenance — {target || 'none'}
          </h3>
          <p className="text-xs text-slate-400">
            Correlate checks independent providers/sources; it never upgrades AI hypotheses.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter findings..."
            className="rounded-lg border border-slate-700 bg-slate-900/90 px-3 py-1.5 text-xs text-slate-200 placeholder-slate-500"
          />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-900/90 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">All ({findings.length})</option>
            {STATUS_OPTIONS.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <button
            onClick={onCorrelate}
            className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
          >
            Correlate sources
          </button>
        </div>
      </div>

      {filtered.length ? (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Value</th>
                <th className="py-2 pr-3">Source & Provenance</th>
                <th className="py-2 pr-3">Conf.</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2"></th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((f) => (
                <tr key={f.id} title={f.why} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                  <td className="py-2 pr-3 font-mono text-[11px] text-sky-300">{f.type}</td>
                  <td className="max-w-md break-words py-2 pr-3 text-slate-100">{f.value}</td>
                  <td className="py-2 pr-3">
                    {f.url ? (
                      <a href={safeHref(f.url)} target="_blank" rel="noopener noreferrer" className="text-sky-400 hover:underline">
                        {f.source}
                      </a>
                    ) : (
                      <span>{f.source}</span>
                    )}
                    <div className="text-[11px] text-slate-500">
                      {f.ts.slice(0, 19)}Z · {f.method}
                    </div>
                  </td>
                  <td className="py-2 pr-3 text-slate-300">{f.conf}</td>
                  <td className="py-2 pr-3">
                    <select
                      value={f.status}
                      onChange={(e) => onStatusChange(f.id, e.target.value as VerificationStatus)}
                      className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
                    >
                      {STATUS_OPTIONS.map((o) => (
                        <option key={o} value={o}>{o}</option>
                      ))}
                    </select>
                  </td>
                  <td className="py-2 text-right">
                    <button
                      onClick={() => onDelete(f.id)}
                      className="rounded px-2 py-1 text-slate-400 hover:bg-rose-500/20 hover:text-rose-300"
                      title="Remove finding"
                    >
                      ✕
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="text-sm text-slate-400">No matching findings.</p>
      )}
    </div>
  );
}
