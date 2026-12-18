import type { AIResult, CorrelationResult, Finding, Investigation, ProviderState } from '../../types';
import { buildCsvReport, buildJsonReport, buildMarkdownReport, downloadTextFile } from '../../lib/reports';

interface Props {
  inv: Investigation | null;
  findings: Finding[];
  providers: Record<string, ProviderState>;
  corr: CorrelationResult | null;
  ai: AIResult | null;
}

export function ReportsTab({ inv, findings, providers, corr, ai }: Props) {
  const markdown = inv ? buildMarkdownReport(inv, findings, providers, corr, ai) : '';

  return (
    <div className="space-y-4">
      <div className="glass-card flex flex-wrap items-center justify-between gap-2 rounded-xl p-4 no-print">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Professional Investigation Reports — {inv?.input || 'none'}
          </h3>
          <p className="text-xs text-slate-400">
            Includes collection scope, timestamps, provenance, verification status, confidence notes, timeline, graph summary, provider failures & limitations.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            disabled={!inv}
            onClick={() => inv && downloadTextFile(`obsydra-${inv.id}.md`, markdown, 'text/markdown')}
            className="rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-40"
          >
            Markdown
          </button>
          <button
            disabled={!inv}
            onClick={() => inv && downloadTextFile(`obsydra-${inv.id}.json`, buildJsonReport(inv, findings, providers, corr, ai), 'application/json')}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:border-sky-500/40 disabled:opacity-40"
          >
            JSON
          </button>
          <button
            disabled={!inv}
            onClick={() => inv && downloadTextFile(`obsydra-${inv.id}.csv`, buildCsvReport(findings), 'text/csv')}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:border-sky-500/40 disabled:opacity-40"
          >
            CSV
          </button>
          <button
            disabled={!inv}
            onClick={() => window.print()}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:border-sky-500/40 disabled:opacity-40"
          >
            PDF (Print)
          </button>
        </div>
      </div>

      <div className="glass-card rounded-xl p-5">
        <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-200">
          {markdown || 'Run an investigation to generate a report preview.'}
        </pre>
      </div>
    </div>
  );
}
