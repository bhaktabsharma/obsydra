import { useState } from 'react';
import type { AppConfig } from '../../types';
import { PROVIDERS_META, backendJson, fetchJson } from '../../lib/providers';
import { safeHref } from '../../lib/classify';

interface Props {
  cfg: AppConfig;
  onToggleProvider: (id: string, enabled: boolean) => void;
}

export function SourcesTab({ cfg, onToggleProvider }: Props) {
  const [testResults, setTestResults] = useState<Record<string, string>>({});
  const [backendCaps, setBackendCaps] = useState<any>(null);

  async function runTest(id: string) {
    setTestResults((p) => ({ ...p, [id]: 'testing…' }));
    try {
      if (id === 'backend') {
        const h = await fetchJson(cfg.backend.replace(/\/+$/, '') + '/health');
        const caps = await backendJson(cfg, '/api/providers');
        setBackendCaps(caps);
        setTestResults((p) => ({ ...p, [id]: `OK v${h.version} (auth=${h.auth})` }));
      } else if (id === 'aibackend') {
        const h = await fetchJson(cfg.ai.replace(/\/+$/, '') + '/health');
        setTestResults((p) => ({ ...p, [id]: `OK (${h.status})` }));
      } else if (id === 'dns' || id === 'mail') {
        await fetchJson('https://dns.google/resolve?name=example.com&type=A');
        setTestResults((p) => ({ ...p, [id]: 'OK' }));
      } else if (id === 'rdap') {
        await fetchJson('https://rdap.org/domain/example.com');
        setTestResults((p) => ({ ...p, [id]: 'OK' }));
      } else if (id === 'ghu' || id === 'gho') {
        await fetchJson('https://api.github.com/rate_limit');
        setTestResults((p) => ({ ...p, [id]: 'OK' }));
      } else if (cfg.backend) {
        const caps = await backendJson(cfg, '/api/providers');
        setBackendCaps(caps);
        setTestResults((p) => ({ ...p, [id]: 'Backend reachable' }));
      } else {
        setTestResults((p) => ({ ...p, [id]: 'Needs backend URL' }));
      }
    } catch (e: any) {
      setTestResults((p) => ({ ...p, [id]: `Failed: ${e.message}` }));
    }
  }

  return (
    <div className="space-y-4">
      <div className="glass-card rounded-xl p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Service Health & Commercial Key Status
          </h3>
          <div className="flex gap-2">
            <button
              onClick={() => runTest('backend')}
              className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1 text-xs text-sky-200 hover:bg-sky-500/25"
            >
              Test OSINT API {testResults.backend ? `(${testResults.backend})` : ''}
            </button>
            <button
              onClick={() => runTest('aibackend')}
              className="rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-3 py-1 text-xs text-indigo-200 hover:bg-indigo-500/25"
            >
              Test AI Backend {testResults.aibackend ? `(${testResults.aibackend})` : ''}
            </button>
          </div>
        </div>
        {backendCaps && (
          <div className="grid gap-2 text-xs sm:grid-cols-3 lg:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
              Shodan Key: <strong className="text-slate-100">{backendCaps.shodan ? 'Configured' : 'Not configured'}</strong>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
              VirusTotal Key: <strong className="text-slate-100">{backendCaps.virustotal ? 'Configured' : 'Not configured'}</strong>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
              Censys Key: <strong className="text-slate-100">{backendCaps.censys ? 'Configured' : 'Not configured'}</strong>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
              urlscan.io Key: <strong className="text-slate-100">{backendCaps.urlscan ? 'Configured' : 'Not configured'}</strong>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
              ProjectDiscovery: <strong className="text-slate-100">{backendCaps.projectdiscovery ? 'Configured' : 'Not configured'}</strong>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
              DNSDumpster: <strong className="text-slate-100">{backendCaps.dnsdumpster ? 'Configured' : 'Not configured'}</strong>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2">
              Username Platforms: <strong className="text-slate-100">{backendCaps.username_platforms}</strong>
            </div>
          </div>
        )}
      </div>

      <div className="glass-card rounded-xl p-4">
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
          Modular Source Registry (API keys stay strictly server-side)
        </h3>
        <div className="divide-y divide-slate-800/70">
          {Object.values(PROVIDERS_META).map((p) => {
            const enabled = !cfg.off[p.id];
            return (
              <div key={p.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs">
                <label className="flex items-center gap-2 text-slate-200">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => onToggleProvider(p.id, e.target.checked)}
                    className="rounded border-slate-600 bg-slate-900 text-sky-400"
                  />
                  <span>{p.name}</span>
                  {p.docs && (
                    <a href={safeHref(p.docs)} target="_blank" rel="noopener noreferrer" className="text-sky-400 hover:underline">
                      docs
                    </a>
                  )}
                </label>
                <div className="flex items-center gap-2 text-slate-400">
                  <span>{cfg.last[p.id] ? `last ok ${cfg.last[p.id].slice(0, 19)}Z` : 'never run'}</span>
                  <button
                    onClick={() => runTest(p.id)}
                    className="rounded border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] text-slate-200 hover:border-sky-500/40"
                  >
                    Test
                  </button>
                  {testResults[p.id] && <span className="text-sky-300">{testResults[p.id]}</span>}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
