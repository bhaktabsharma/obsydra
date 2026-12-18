import type { AIResult, CorrelationResult, Finding, Investigation, ProviderState } from '../types';
import { csvCell } from './classify';
import { PROVIDERS_META } from './providers';

export interface TimelineEvent {
  date: string;
  ts: number;
  type: string;
  value: string;
  source: string;
  url: string;
}

export function extractTimeline(findings: Finding[]): TimelineEvent[] {
  const dated = findings
    .filter((f) => /^(rdap-(registration|expiration|last-changed|transfer)|github-created|wayback-snapshot|exif-datetime|video-tag-creation)/.test(f.type))
    .map((f) => {
      const raw = String(f.value)
        .split(' ')[0]
        .replace(/^(\d{4}):(\d{2}):(\d{2})/, '$1-$2-$3')
        .replace(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/, '$1-$2-$3T$4:$5:$6Z');
      const ts = Date.parse(raw);
      return { ts, f };
    })
    .filter((x) => !Number.isNaN(x.ts))
    .sort((a, b) => a.ts - b.ts);

  return dated.map(({ ts, f }) => ({
    date: new Date(ts).toISOString().slice(0, 10),
    ts,
    type: f.type,
    value: String(f.value).slice(0, 120),
    source: f.source,
    url: f.url,
  }));
}

export function buildMarkdownReport(
  inv: Investigation,
  findings: Finding[],
  providers: Record<string, ProviderState>,
  corr: CorrelationResult | null,
  ai: AIResult | null
): string {
  const timeline = extractTimeline(findings);
  const provLines = Object.keys(providers).length
    ? Object.entries(providers)
        .map(([k, s]) => `- ${PROVIDERS_META[k]?.name || k}: ${s.status}${s.count != null ? ` (${s.count} findings)` : ''}${s.detail ? ` — ${s.detail}` : ''}`)
        .join('\n')
    : '- (see individual finding provider fields)';

  const failures = Object.entries(providers)
    .filter(([, s]) => ['failed', 'unavailable', 'not_configured', 'skipped'].includes(s.status))
    .map(([k, s]) => `- ${PROVIDERS_META[k]?.name || k}: ${s.status}${s.detail ? ` (${s.detail})` : ''}`)
    .join('\n') || '- none';

  const tlLines = timeline.length
    ? timeline.map((t) => `- ${t.date} — **${t.type}**: ${t.value} (${t.source})`).join('\n')
    : '- no dated events collected';

  const relLines = corr
    ? [
        `Corroborated clusters: ${corr.clusters.filter((c) => c.corroborated).length}`,
        `Possible unconfirmed relationships: ${corr.links.length}`,
        ...corr.links.map((l) => `- ${l.basis} (${l.confidence}) — ${l.note}`),
      ].join('\n')
    : '- Correlation not yet run';

  return `# OBSYDRA V2 Investigation Report

- **Target:** ${inv.input}
- **Classification:** ${inv.types.join(', ')}
- **Collected:** ${inv.ts}
- **Findings:** ${findings.length} (${inv.dup} duplicates removed)
- **Scope:** Passive, public-source collection from the providers listed below

## Provider Coverage
${provLines}

## Provider Failures, Skipped & Unavailable
${failures}

## Findings & Source References
${
  findings
    .map((e) => `- [${e.status} / ${e.conf}] **${e.type}**: ${e.value} — ${e.source}${e.url ? ` <${e.url}>` : ''} (${e.ts})${e.why ? `\n  *Confidence note:* ${e.why}` : ''}`)
    .join('\n') || '- none'
}

## Relationship Graph Summary
${relLines}

## Timeline
${tlLines}

## Investigation Limitations
- Findings marked **Unverified** are leads, not confirmed facts. Shared usernames, handles, or company names do not prove common identity.
- Providers that failed, timed out, were skipped, or were not configured are **not** evidence of absence.
- Automated correlation indicates independent collection paths or shared infrastructure, not proof of ownership.
${ai ? `\n## AI-Generated Analysis (Unverified Hypotheses — ${ai.model} @ ${ai.ts})\n${ai.out}\n` : ''}`;
}

export function buildJsonReport(
  inv: Investigation,
  findings: Finding[],
  providers: Record<string, ProviderState>,
  corr: CorrelationResult | null,
  ai: AIResult | null
): string {
  return JSON.stringify(
    {
      schema: 'obsydra-v2-report',
      generated_at: new Date().toISOString(),
      investigation: inv,
      providers,
      findings,
      correlation: corr,
      timeline: extractTimeline(findings),
      ai_hypotheses: ai,
      limitations: [
        'Findings marked Unverified are leads, not confirmed facts.',
        'Shared usernames or names do not prove common identity.',
        'Failed, skipped, or unconfigured providers are not evidence of absence.',
      ],
    },
    null,
    2
  );
}

export function buildCsvReport(findings: Finding[]): string {
  const header = ['id', 'type', 'value', 'source', 'url', 'provider', 'status', 'confidence', 'method', 'timestamp', 'why'].join(',');
  const rows = findings.map((f) =>
    [f.id, f.type, f.value, f.source, f.url, f.provider, f.status, f.conf, f.method, f.ts, f.why].map(csvCell).join(',')
  );
  return [header, ...rows].join('\n');
}

export function downloadTextFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
