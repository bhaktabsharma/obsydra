import { useState } from 'react';
import type { AIResult, Investigation } from '../../types';

interface Props {
  inv: Investigation | null;
  hasAiBackend: boolean;
  aiResult: AIResult | null;
  aiStatus: string;
  onRunAI: (task: string, mode?: string, question?: string) => void;
}

const MODES: Array<{ label: string; task: string; mode?: string }> = [
  { label: 'Investigation Plan', task: 'analyze', mode: 'plan' },
  { label: 'Query Expansion', task: 'analyze', mode: 'queries' },
  { label: 'Gap Analysis', task: 'analyze', mode: 'gaps' },
  { label: 'Contradictions', task: 'analyze', mode: 'contradictions' },
  { label: 'Source Analysis', task: 'analyze', mode: 'sources' },
  { label: 'Media Context', task: 'analyze', mode: 'media' },
  { label: 'Evidence Q&A', task: 'analyze', mode: 'qa' },
  { label: 'Summarize', task: 'summarize' },
  { label: 'Draft Report', task: 'report' },
];

export function AiAnalystTab({ inv, hasAiBackend, aiResult, aiStatus, onRunAI }: Props) {
  const [question, setQuestion] = useState('');

  return (
    <div className="space-y-4">
      <div className="glass-card rounded-xl p-4">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            AI Investigation Assistant (Cyber-AI-Backend · app: &quot;obsydra&quot;)
          </h3>
          {!hasAiBackend && (
            <span className="rounded bg-amber-500/15 px-2 py-0.5 text-[11px] text-amber-300">
              Set HTTPS AI Backend URL in Settings
            </span>
          )}
        </div>
        <p className="mb-3 text-xs text-slate-400">
          AI output is strictly separated from source-backed findings and marked as unverified hypotheses. AI never fabricates collected intelligence.
        </p>

        <textarea
          rows={2}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Optional natural-language evidence question (e.g. Which findings corroborate the primary domain? What gaps remain?)"
          className="mb-3 w-full rounded-lg border border-slate-700 bg-slate-950/80 p-2.5 text-xs text-slate-200 placeholder-slate-500"
        />

        <div className="flex flex-wrap items-center gap-2">
          {MODES.map((m) => (
            <button
              key={m.label}
              disabled={!inv}
              onClick={() => onRunAI(m.task, m.mode, question)}
              className="rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-200 transition hover:bg-sky-500/25 disabled:opacity-40"
            >
              {m.label}
            </button>
          ))}
          {aiStatus && <span className="ml-2 text-xs text-amber-300">{aiStatus}</span>}
        </div>
      </div>

      {aiResult && (
        <div className="glass-card rounded-xl border-indigo-500/30 p-4">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-indigo-300">
              AI-Generated Hypotheses (Unverified — Not Source Evidence)
            </span>
            <span className="font-mono text-[11px] text-slate-400">
              {aiResult.model} · {aiResult.ts.slice(0, 19)}Z
            </span>
          </div>
          <div className="whitespace-pre-wrap text-xs leading-relaxed text-slate-200">{aiResult.out}</div>
        </div>
      )}
    </div>
  );
}
