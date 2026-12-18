import type { Finding } from '../../types';
import { extractTimeline } from '../../lib/reports';
import { safeHref } from '../../lib/classify';

export function TimelineTab({ target, findings }: { target: string; findings: Finding[] }) {
  const events = extractTimeline(findings);

  return (
    <div className="glass-card rounded-xl p-4">
      <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
        Chronological Timeline — {target || 'none'}
      </h3>
      {events.length ? (
        <div className="relative space-y-3 border-l border-slate-700 pl-4">
          {events.map((ev, i) => (
            <div key={i} className="relative rounded-lg border border-slate-800/80 bg-slate-900/60 p-3 text-xs">
              <span className="absolute -left-[21px] top-3.5 h-2.5 w-2.5 rounded-full border border-sky-400 bg-slate-950" />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono font-semibold text-sky-300">{ev.date}</span>
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">{ev.type}</span>
              </div>
              <div className="mt-1 text-slate-100">{ev.value}</div>
              <div className="mt-1 text-slate-400">
                Source:{' '}
                {ev.url ? (
                  <a href={safeHref(ev.url)} target="_blank" rel="noopener noreferrer" className="text-sky-400 hover:underline">
                    {ev.source}
                  </a>
                ) : (
                  ev.source
                )}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-sm text-slate-400">
          No dated events (RDAP registration/expiry, GitHub created, Wayback snapshots, EXIF/video creation timestamps) collected yet.
        </p>
      )}
    </div>
  );
}
