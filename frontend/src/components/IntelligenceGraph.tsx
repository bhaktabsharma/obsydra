import { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import type { CorrelationResult, Finding } from '../types';
import { PROVIDERS_META } from '../lib/providers';

interface Props {
  target: string;
  findings: Finding[];
  corr: CorrelationResult | null;
}

const STATUS_COLOR: Record<string, string> = {
  Observed: '#4ade80',
  'Independently corroborated': '#38bdf8',
  Unverified: '#fbbf24',
  Contradicted: '#f87171',
  Unavailable: '#64748b',
};

export function IntelligenceGraph({ target, findings, corr }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [selectedInfo, setSelectedInfo] = useState<string>('Click any node to inspect provenance and status.');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const filtered = (statusFilter === 'all' ? findings : findings.filter((f) => f.status === statusFilter)).slice(0, 150);
    const ids = new Set(filtered.map((f) => f.id));

    const elements: cytoscape.ElementDefinition[] = [
      {
        data: {
          id: 'root',
          label: (target || 'Target').slice(0, 40),
          kind: 'root',
          info: `Investigation target: ${target || 'none'}`,
        },
      },
    ];

    const providers = [...new Set(filtered.map((f) => f.provider))];
    for (const p of providers) {
      const pname = (PROVIDERS_META[p]?.name || p).split(' (')[0];
      elements.push(
        { data: { id: `p:${p}`, label: pname, kind: 'prov', info: `Provider: ${PROVIDERS_META[p]?.name || p}` } },
        { data: { id: `ep:${p}`, source: 'root', target: `p:${p}` } }
      );
    }

    for (const f of filtered) {
      elements.push(
        {
          data: {
            id: f.id,
            label: f.value.slice(0, 26),
            color: STATUS_COLOR[f.status] || '#64748b',
            kind: 'f',
            info: `[${f.status} · ${f.conf}] ${f.type}: ${f.value} (${f.source})`,
          },
        },
        { data: { id: `ef:${f.id}`, source: `p:${f.provider}`, target: f.id } }
      );
    }

    const addGroupEdges = (arr: string[], prefix: string, cls: string) => {
      const present = arr.filter((id) => ids.has(id));
      for (let i = 1; i < present.length; i++) {
        elements.push({ data: { id: `${prefix}-${i}`, source: present[0], target: present[i] }, classes: cls });
      }
    };

    (corr?.links || []).forEach((l, idx) => addGroupEdges(l.ids, `r${idx}`, 'rel'));
    (corr?.clusters || []).filter((c) => c.corroborated).forEach((c, idx) => addGroupEdges(c.ids, `c${idx}`, 'cor'));

    const cy = cytoscape({
      container: el,
      elements,
      layout: { name: 'cose', animate: false },
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            'font-size': 10,
            color: '#cbd5e1',
            'text-valign': 'bottom',
            'text-margin-y': 4,
            'background-color': '#38bdf8',
            width: 14,
            height: 14,
          },
        },
        { selector: 'node[kind="root"]', style: { width: 30, height: 30, 'background-color': '#38bdf8' } },
        { selector: 'node[kind="prov"]', style: { 'background-color': '#6366f1', shape: 'round-rectangle', width: 20, height: 20 } },
        { selector: 'node[kind="f"]', style: { 'background-color': 'data(color)' } },
        { selector: 'edge', style: { width: 1, 'line-color': '#334155' } },
        { selector: '.rel', style: { 'line-style': 'dashed', 'line-color': '#fbbf24', width: 2 } },
        { selector: '.cor', style: { 'line-color': '#38bdf8', width: 2 } },
      ],
    });

    cy.on('tap', 'node', (evt) => {
      setSelectedInfo(evt.target.data('info') || evt.target.data('label'));
    });

    return () => cy.destroy();
  }, [target, findings, corr, statusFilter]);

  return (
    <div className="glass-card rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Intelligence Graph — {target || 'No active target'}
          </h3>
          <p className="text-xs text-slate-400">
            Target → Providers → Findings (up to 150). Solid cyan = corroborated; dashed amber = possible shared-domain link.
          </p>
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900/90 px-2.5 py-1 text-xs text-slate-200"
        >
          <option value="all">All statuses ({findings.length})</option>
          <option value="Observed">Observed</option>
          <option value="Independently corroborated">Corroborated</option>
          <option value="Unverified">Unverified</option>
        </select>
      </div>
      <div ref={containerRef} className="h-[520px] w-full rounded-lg border border-slate-800 bg-slate-950/70" />
      <p className="mt-2 rounded-lg border border-slate-800/80 bg-slate-900/60 px-3 py-2 text-xs text-sky-200">{selectedInfo}</p>
    </div>
  );
}
