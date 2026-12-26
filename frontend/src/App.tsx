import { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  Bot,
  Clock,
  FileSearch,
  FileText,
  Film,
  Globe,
  History,
  Network,
  Search,
  Server,
  Settings,
} from 'lucide-react';
import type {
  AIResult,
  AppConfig,
  Classification,
  CorrelationResult,
  Finding,
  GapItem,
  Investigation,
  MediaFrame,
  ProviderState,
  VerificationStatus,
  WorkspaceTab,
} from './types';
import { classifyInput, parseNaturalOsintPrompt } from './lib/classify';
import {
  backendJson,
  collectCrt,
  collectDns,
  collectGdelt,
  collectGithubOrg,
  collectGithubUser,
  collectMail,
  collectPtr,
  collectRdapDomain,
  collectRdapIp,
  collectUsernameTemplates,
  collectWayback,
  makeFinding,
  uploadMedia,
} from './lib/providers';
import { GlobeBackground } from './components/GlobeBackground';
import { OverviewTab } from './components/Tabs/OverviewTab';
import { FindingsTab } from './components/Tabs/FindingsTab';
import { SourcesTab } from './components/Tabs/SourcesTab';
import { RelationshipsTab } from './components/Tabs/RelationshipsTab';
import { TimelineTab } from './components/Tabs/TimelineTab';
import { MediaTab } from './components/Tabs/MediaTab';
import { SearchResultsTab } from './components/Tabs/SearchResultsTab';
import { AiAnalystTab } from './components/Tabs/AiAnalystTab';
import { ReportsTab } from './components/Tabs/ReportsTab';
import { HistoryModal } from './components/Modals/HistoryModal';
import { SettingsModal } from './components/Modals/SettingsModal';

const DEFAULT_AI_URL = 'https://cyber-ai-backend-dh7o.onrender.com';

const DEFAULT_CFG: AppConfig = {
  backend: '',
  ai: DEFAULT_AI_URL,
  token: '',
  ret: 0,
  site: false,
  off: {},
  custom: '',
  last: {},
  reducedMotion: false,
  showGlobe: true,
};

const TABS: Array<{ id: WorkspaceTab; label: string; icon: typeof Activity }> = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'findings', label: 'Findings', icon: FileSearch },
  { id: 'sources', label: 'Sources', icon: Server },
  { id: 'relationships', label: 'Relationships', icon: Network },
  { id: 'timeline', label: 'Timeline', icon: Clock },
  { id: 'media', label: 'Media', icon: Film },
  { id: 'search', label: 'Search results', icon: Search },
  { id: 'ai', label: 'AI analysis', icon: Bot },
  { id: 'reports', label: 'Reports', icon: FileText },
];

interface PersistedState {
  ev: Finding[];
  hist: Investigation[];
  cfg: AppConfig;
  ai: AIResult | null;
}

function loadState(): PersistedState {
  try {
    const raw = JSON.parse(localStorage.getItem('obsydra') || '{}');
    const cfg = { ...DEFAULT_CFG, ...(raw.cfg || {}) };
    if (!cfg.ai) cfg.ai = DEFAULT_AI_URL;
    let hist: Investigation[] = Array.isArray(raw.hist) ? raw.hist : [];
    let ev: Finding[] = Array.isArray(raw.ev) ? raw.ev : [];
    if (cfg.ret > 0) {
      const cutoff = Date.now() - cfg.ret * 864e5;
      const old = new Set(hist.filter((h) => Date.parse(h.ts) < cutoff).map((h) => h.id));
      if (old.size) {
        hist = hist.filter((h) => !old.has(h.id));
        ev = ev.filter((e) => !old.has(e.inv));
      }
    }
    return { ev, hist, cfg, ai: raw.ai || null };
  } catch {
    return { ev: [], hist: [], cfg: DEFAULT_CFG, ai: null };
  }
}

export default function App() {
  const [state, setState] = useState<PersistedState>(() => loadState());
  const [tab, setTab] = useState<WorkspaceTab>('overview');
  const [query, setQuery] = useState('');
  const [pendingChoices, setPendingChoices] = useState<Classification[] | null>(null);
  const [curInv, setCurInv] = useState<Investigation | null>(() => loadState().hist[0] || null);
  const [providers, setProviders] = useState<Record<string, ProviderState>>({});
  const [gaps, setGaps] = useState<GapItem[] | null>(null);
  const [corr, setCorr] = useState<CorrelationResult | null>(null);
  const [frames, setFrames] = useState<MediaFrame[]>([]);
  const [contactSheet, setContactSheet] = useState<string | null>(null);
  const [aiStatus, setAiStatus] = useState('');
  const [toast, setToast] = useState('');
  const [histOpen, setHistOpen] = useState(false);
  const [setOpen, setSetOpen] = useState(false);
  const [serverItems, setServerItems] = useState<any[] | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    try {
      // Do not persist the API token in localStorage by default
      const sanitized: PersistedState = {
        ...state,
        cfg: { ...state.cfg, token: '' },
      };
      localStorage.setItem('obsydra', JSON.stringify(sanitized));
    } catch {
      notify('Local storage full — export, then clear evidence');
    }
  }, [state]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  function notify(msg: string) {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 3600);
  }

  const activeFindings = useMemo(
    () => (curInv ? state.ev.filter((e) => e.inv === curInv.id) : []),
    [curInv, state.ev]
  );

  function addFindings(inv: Investigation, list: Array<Omit<Finding, 'id' | 'inv' | 'entity' | 'ts'>>) {
    if (!list.length) return 0;
    let addedCount = 0;
    let dupCount = 0;
    setState((prev) => {
      const seen = new Set(
        prev.ev.filter((e) => e.inv === inv.id).map((f) => `${f.type}|${f.value}|${f.provider}`)
      );
      const nextEv = [...prev.ev];
      const now = new Date().toISOString();
      for (const f of list) {
        const k = `${f.type}|${f.value}|${f.provider}`;
        if (seen.has(k)) {
          dupCount++;
          continue;
        }
        seen.add(k);
        nextEv.push({
          ...f,
          id: crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`,
          inv: inv.id,
          entity: inv.input,
          ts: now,
        });
        addedCount++;
      }
      if (nextEv.length > 3000) nextEv.splice(0, nextEv.length - 3000);
      const nextHist = prev.hist.map((h) => (h.id === inv.id ? { ...h, dup: h.dup + dupCount } : h));
      return { ...prev, ev: nextEv, hist: nextHist };
    });
    if (dupCount) setCurInv((c) => (c && c.id === inv.id ? { ...c, dup: c.dup + dupCount } : c));
    return addedCount;
  }

  async function runSingle(inv: Investigation, id: string, fn: () => Promise<Array<Omit<Finding, 'id' | 'inv' | 'entity' | 'ts'>>>) {
    if (state.cfg.off[id]) {
      setProviders((p) => ({ ...p, [id]: { status: 'skipped' } }));
      return;
    }
    setProviders((p) => ({ ...p, [id]: { status: 'running' } }));
    try {
      const fs = await fn();
      addFindings(inv, fs);
      setProviders((p) => ({ ...p, [id]: { status: fs.length ? 'ok' : 'empty', count: fs.length } }));
      setState((prev) => ({ ...prev, cfg: { ...prev.cfg, last: { ...prev.cfg.last, [id]: new Date().toISOString() } } }));
    } catch (e: any) {
      setProviders((p) => ({
        ...p,
        [id]: { status: 'failed', detail: e.name === 'TimeoutError' ? 'timeout' : e.message },
      }));
    }
  }

  async function runBackendGroup(inv: Investigation, ids: string[], call: () => Promise<any>) {
    setProviders((p) => {
      const next = { ...p };
      ids.forEach((id) => (next[id] = { status: 'running' }));
      return next;
    });
    try {
      const d = await call();
      if (d.suggested_domains?.length) {
        setCurInv((c) => (c && c.id === inv.id ? { ...c, suggestedDomains: d.suggested_domains } : c));
      }
      if (d.frames) setFrames(d.frames);
      if (d.contact_sheet_b64) setContactSheet(d.contact_sheet_b64);

      const nextProv: Record<string, ProviderState> = {};
      for (const [k, v] of Object.entries<any>(d.providers || {})) {
        const ok = v.status === 'ok' || v.status === 'empty';
        if (ok) {
          addFindings(
            inv,
            (d.findings || []).filter((f: any) => f.provider === k)
          );
        }
        nextProv[k] = {
          status: v.status,
          count: v.count,
          detail: v.detail,
        };
      }
      setProviders((p) => {
        const merged = { ...p };
        ids.forEach((id) => {
          if (!(id in nextProv)) delete merged[id];
        });
        return { ...merged, ...nextProv };
      });
    } catch (e: any) {
      const msg = e.name === 'TimeoutError' ? 'timeout' : e.message;
      setProviders((p) => {
        const next = { ...p };
        ids.forEach((id) => (next[id] = { status: 'failed', detail: msg }));
        return next;
      });
    }
  }

  async function startInvestigation(
    rawInput?: string,
    choiceIdx?: number,
    opts?: { stayOnTab?: WorkspaceTab; forcedChoice?: Classification; extraQueries?: Array<{ category: string; query: string }> }
  ): Promise<{ inv: Investigation; collected: Finding[]; providerMap: Record<string, ProviderState> } | null> {
    const raw = (rawInput ?? query).trim();
    if (!raw) return null;
    if (raw.length > 300) {
      notify('Input too long (max 300 chars)');
      return null;
    }

    const choices = opts?.forcedChoice ? [opts.forcedChoice] : classifyInput(raw);
    if (choices.length > 1 && choiceIdx === undefined) {
      setPendingChoices(choices);
      return null;
    }

    const picked = choices[choiceIdx ?? 0];
    setPendingChoices(null);

    const inv: Investigation = {
      id: Date.now().toString(36),
      input: raw,
      types: [picked.type],
      ts: new Date().toISOString(),
      dup: 0,
      ho: { type: picked.type, value: picked.value },
    };

    const collectedRef: Finding[] = [];
    const provRef: Record<string, ProviderState> = {};

    setCurInv(inv);
    setProviders({});
    setGaps(null);
    setCorr(null);
    setFrames([]);
    setContactSheet(null);
    setTab(opts?.stayOnTab || 'overview');
    setState((prev) => ({ ...prev, hist: [inv, ...prev.hist].slice(0, 50) }));

    const skip = Object.keys(state.cfg.off).filter((k) => state.cfg.off[k]);
    const hasBackend = Boolean(state.cfg.backend.trim());
    const jobs: Array<Promise<void>> = [];

    const trackSingle = async (id: string, fn: () => Promise<Array<Omit<Finding, 'id' | 'inv' | 'entity' | 'ts'>>>) => {
      if (state.cfg.off[id]) {
        provRef[id] = { status: 'skipped' };
        setProviders((p) => ({ ...p, [id]: { status: 'skipped' } }));
        return;
      }
      provRef[id] = { status: 'running' };
      setProviders((p) => ({ ...p, [id]: { status: 'running' } }));
      try {
        const fs = await fn();
        const now = new Date().toISOString();
        fs.forEach((f, idx) =>
          collectedRef.push({ ...f, id: `${inv.id}-${id}-${idx}`, inv: inv.id, entity: inv.input, ts: now })
        );
        addFindings(inv, fs);
        const st: ProviderState = { status: fs.length ? 'ok' : 'empty', count: fs.length };
        provRef[id] = st;
        setProviders((p) => ({ ...p, [id]: st }));
        setState((prev) => ({ ...prev, cfg: { ...prev.cfg, last: { ...prev.cfg.last, [id]: now } } }));
      } catch (e: any) {
        const st: ProviderState = { status: 'failed', detail: e.name === 'TimeoutError' ? 'timeout' : e.message };
        provRef[id] = st;
        setProviders((p) => ({ ...p, [id]: st }));
      }
    };

    const trackGroup = async (ids: string[], call: () => Promise<any>) => {
      await runBackendGroup(inv, ids, async () => {
        const d = await call();
        const now = new Date().toISOString();
        for (const [k, v] of Object.entries<any>(d.providers || {})) {
          provRef[k] = { status: v.status, count: v.count, detail: v.detail };
          if (v.status === 'ok' || v.status === 'empty') {
            (d.findings || [])
              .filter((f: any) => f.provider === k)
              .forEach((f: any, idx: number) =>
                collectedRef.push({ ...f, id: `${inv.id}-${k}-${idx}`, inv: inv.id, entity: inv.input, ts: now })
              );
          }
        }
        return d;
      });
    };

    if (picked.type === 'domain') {
      if (hasBackend) {
        jobs.push(
          trackGroup(['dns', 'rdap', 'crt', 'wayback', 'internetdb', 'vt', 'shodan', 'censys', 'securitytrails', 'urlscan', 'projectdiscovery', 'dnsdumpster', 'site'], () =>
            backendJson(state.cfg, '/api/domain', 'POST', { domain: picked.value, fetch_site: state.cfg.site, skip })
          )
        );
      } else {
        jobs.push(
          trackSingle('dns', () => collectDns(picked.value)),
          trackSingle('rdap', () => collectRdapDomain(picked.value)),
          trackSingle('crt', () => collectCrt(picked.value)),
          trackSingle('wayback', () => collectWayback(picked.value))
        );
      }
    } else if (picked.type === 'ip') {
      if (hasBackend) {
        jobs.push(trackGroup(['rdap', 'dns', 'internetdb', 'shodan', 'vt', 'censys', 'urlscan'], () => backendJson(state.cfg, '/api/ip', 'POST', { ip: picked.value, skip })));
      } else {
        jobs.push(trackSingle('rdap', () => collectRdapIp(picked.value)), trackSingle('dns', () => collectPtr(picked.value)));
      }
    } else if (picked.type === 'email') {
      if (hasBackend) {
        jobs.push(trackGroup(['mail', 'gravatar'], () => backendJson(state.cfg, '/api/email', 'POST', { email: picked.value, skip })));
      } else {
        jobs.push(trackSingle('mail', () => collectMail(picked.value)));
      }
    } else if (picked.type === 'username') {
      if (hasBackend) {
        const custom = state.cfg.custom
          .split('\n')
          .map((l) => l.split('|').map((x) => x.trim()))
          .filter((p) => p.length === 2 && p[0])
          .map(([name, template]) => ({ name, template }));
        jobs.push(trackSingle('users', async () => (await backendJson(state.cfg, '/api/username', 'POST', { username: picked.value, custom })).findings));
      } else {
        jobs.push(trackSingle('users', async () => collectUsernameTemplates(picked.value, state.cfg.custom)));
      }
      jobs.push(trackSingle('ghu', () => collectGithubUser(picked.value)));
    } else if (picked.type === 'company' || picked.type === 'query') {
      if (hasBackend) {
        jobs.push(trackGroup(['wd', 'gdelt', 'gho'], () => backendJson(state.cfg, '/api/company', 'POST', { name: picked.value, skip })));
      } else {
        jobs.push(trackSingle('gdelt', () => collectGdelt(picked.value)), trackSingle('gho', () => collectGithubOrg(picked.value)));
      }
    }

    if (hasBackend && ['domain', 'username', 'company', 'query'].includes(picked.type)) {
      const sq = picked.type === 'username' ? `"${picked.value}"` : picked.value;
      jobs.push(
        trackSingle('srch', async () => {
          const d = await backendJson(state.cfg, '/api/search', 'POST', { q: sq });
          return d.findings || [];
        })
      );
    }

    if (hasBackend && opts?.extraQueries?.length) {
      jobs.push(
        trackGroup(['srch'], () =>
          backendJson(state.cfg, '/api/expand', 'POST', { queries: opts.extraQueries!.slice(0, 6) })
        )
      );
    }

    await Promise.all(jobs);

    if (hasBackend && ['domain', 'username', 'company', 'query', 'ip', 'email'].includes(picked.type)) {
      try {
        const gRes = await backendJson(state.cfg, '/api/gaps', 'POST', {
          type: picked.type,
          value: picked.value,
          providers: {},
        });
        setGaps(gRes.gaps || null);
      } catch {
        setGaps(null);
      }
    }

    return { inv, collected: collectedRef, providerMap: provRef };
  }

  async function handleMediaUpload(file: File, opts: { ocr: boolean; maxFrames: number; sceneThreshold: number }) {
    if (file.size > 100 * 2 ** 20) return notify('Max file size is 100 MB');
    const isV = file.type.startsWith('video');
    const isI = file.type.startsWith('image');
    if (!isV && !isI) return notify('Only image or video files are supported');

    const inv: Investigation = {
      id: Date.now().toString(36),
      input: file.name,
      types: [isV ? 'video' : 'image'],
      ts: new Date().toISOString(),
      dup: 0,
      ho: { type: 'image', value: file.name },
    };
    setCurInv(inv);
    setProviders({});
    setFrames([]);
    setContactSheet(null);
    setTab('media');
    setState((prev) => ({ ...prev, hist: [inv, ...prev.hist].slice(0, 50) }));

    if (state.cfg.backend.trim()) {
      await runBackendGroup(inv, ['mhash', 'exif', 'probe', 'frames', 'ocr'], () =>
        uploadMedia(state.cfg, file, opts.ocr, opts.maxFrames, opts.sceneThreshold)
      );
      return;
    }

    await runSingle(inv, 'file', async () => {
      const buf = await file.arrayBuffer();
      const digest = await crypto.subtle.digest('SHA-256', buf);
      const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
      const L = 'Local (browser)';
      return [
        makeFinding('file-sha256', hex, L, '', 'file', 'Observed', 'High', 'Computed locally in browser', 'local'),
        makeFinding('file-type', file.type, L, '', 'file', 'Observed', 'High', 'Browser File API', 'local'),
        makeFinding('file-size', `${file.size} bytes`, L, '', 'file', 'Observed', 'High', 'Browser File API', 'local'),
      ];
    });
  }

  async function handleCorrelate() {
    if (!state.cfg.backend.trim()) return notify('Set an OSINT Backend URL in Settings');
    if (activeFindings.length < 2) return notify('Need at least 2 findings to correlate');
    try {
      const d: CorrelationResult = await backendJson(state.cfg, '/api/correlate', 'POST', {
        findings: activeFindings.map((e) => ({
          id: e.id,
          type: e.type,
          value: e.value,
          url: e.url || '',
          provider: e.provider,
          source: e.source,
        })),
      });
      const corIds = new Set<string>();
      const provMap = new Map<string, string[]>();
      d.clusters
        .filter((c) => c.corroborated)
        .forEach((c) =>
          c.ids.forEach((id) => {
            corIds.add(id);
            provMap.set(id, c.providers);
          })
        );
      setState((prev) => ({
        ...prev,
        ev: prev.ev.map((f) =>
          corIds.has(f.id) && f.status !== 'Contradicted'
            ? {
                ...f,
                status: 'Independently corroborated',
                why: `Reported by ${(provMap.get(f.id) || []).join(' + ')}. Independent collection paths, not proof of accuracy.`,
              }
            : f
        ),
      }));
      setCorr(d);
      notify(`${corIds.size} findings corroborated; ${d.links.length} possible relationships`);
    } catch (e: any) {
      notify(`Correlation failed: ${e.message}`);
    }
  }

  async function handleRunAI(
    task: string,
    mode?: string,
    question?: string,
    override?: { inv: Investigation; findings: Finding[]; providers: Record<string, ProviderState> }
  ) {
    const base = state.cfg.ai.trim().replace(/\/+$/, '');
    if (!/^https:\/\//.test(base)) return notify('Set an HTTPS AI backend URL in Settings');
    const targetInv = override?.inv || curInv;
    const sourceFindings = override?.findings || activeFindings;
    const sourceProviders = override?.providers || providers;
    if (!targetInv && !(question?.trim() && (mode === 'plan' || mode === 'queries'))) {
      return notify('Run an investigation or enter a query first');
    }

    const effectiveInv = targetInv || {
      id: 'ad-hoc',
      input: question?.trim().slice(0, 120) || 'ad-hoc',
      types: ['query' as const],
      ts: new Date().toISOString(),
      dup: 0,
    };

    let fs = sourceFindings.map((e, i) => ({
      n: i + 1,
      type: e.type,
      value: e.value.slice(0, 160),
      source: e.source,
      status: e.status,
    }));

    const buildPayload = () =>
      JSON.stringify({
        investigation: { input: effectiveInv.input, types: effectiveInv.types, collected: effectiveInv.ts },
        question: question?.trim().slice(0, 300) || undefined,
        mode,
        gaps: (gaps || []).slice(0, 8).map((g) => `${g.category} (${g.reason})`),
        corroborated: (corr?.clusters || [])
          .filter((x) => x.corroborated)
          .slice(0, 10)
          .map((x) => `${x.providers.join('+')}: ${x.basis.slice(0, 80)}`),
        findings: fs,
        providers: Object.fromEntries(Object.entries(sourceProviders).map(([k, s]) => [k, s.status])),
      });

    let serialized = buildPayload();
    while (serialized.length > 9500 && fs.length) {
      fs = fs.slice(0, Math.floor(fs.length * 0.8));
      serialized = buildPayload();
    }

    setAiStatus('Analyzing with Cyber-AI-Backend…');
    try {
      const r = await fetch(base + '/api/ai', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ app: 'obsydra', task, input: JSON.parse(serialized) }),
        signal: AbortSignal.timeout(70000),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || !d.output) throw new Error(d.error || `HTTP ${r.status}`);
      const aiRes: AIResult = {
        out: d.output,
        model: d.model || 'unknown',
        ts: new Date().toISOString(),
        inv: effectiveInv.id,
        mode,
        task,
      };
      setState((prev) => ({ ...prev, ai: aiRes }));
      setAiStatus('');
      setTab('ai');
    } catch (e: any) {
      setAiStatus(`Failed: ${e.message}`);
    }
  }

  async function handleDeepInvestigate(prompt: string) {
    const mission = parseNaturalOsintPrompt(prompt);
    if (!mission.target) return notify('Could not extract a target from your prompt');
    setQuery(mission.target);
    setAiStatus(`Collecting public intelligence on ${mission.target} (${mission.targetType})…`);
    const res = await startInvestigation(mission.target, 0, {
      stayOnTab: 'ai',
      forcedChoice: { type: mission.targetType, value: mission.target, label: mission.targetType },
      extraQueries: mission.extraQueries,
    });
    if (!res) return;
    const filtered = mission.verifiedOnly
      ? res.collected.filter((f) => f.status === 'Observed' || f.status === 'Independently corroborated')
      : res.collected;
    await handleRunAI('analyze', 'qa', prompt, {
      inv: res.inv,
      findings: filtered.length ? filtered : res.collected,
      providers: res.providerMap,
    });
  }

  return (
    <div className="min-h-screen text-slate-200">
      <GlobeBackground enabled={state.cfg.showGlobe} reducedMotion={state.cfg.reducedMotion} />

      <div className="mx-auto flex max-w-[1440px] flex-col gap-4 p-3 sm:p-5">
        {/* Top Workstation Header */}
        <header className="glass-panel flex flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-3 no-print">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-sky-400/40 bg-sky-500/15 text-sky-300">
              <Globe className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold tracking-[0.2em] text-white">OBSYDRA</span>
                <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-sky-300">
                  V2
                </span>
              </div>
              <p className="text-[11px] text-slate-400">Passive Source-Aware OSINT Workstation</p>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              startInvestigation();
            }}
            className="flex min-w-[260px] flex-1 items-center gap-2 sm:max-w-2xl"
          >
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Domain, IP, email, @username, URL, company or query (Ctrl+K)"
              spellCheck={false}
              autoComplete="off"
              className="w-full rounded-xl border border-slate-700/80 bg-slate-950/80 px-4 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
            />
            <button
              type="submit"
              className="rounded-xl bg-sky-400 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-sky-300"
            >
              Investigate
            </button>
          </form>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setHistOpen(true)}
              className="flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/70 px-3 py-2 text-xs text-slate-200 hover:border-sky-500/40"
            >
              <History className="h-3.5 w-3.5" />
              History
            </button>
            <button
              onClick={() => setSetOpen(true)}
              className="flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/70 px-3 py-2 text-xs text-slate-200 hover:border-sky-500/40"
            >
              <Settings className="h-3.5 w-3.5" />
              Settings
            </button>
          </div>
        </header>

        {/* Ambiguous Input Disambiguation */}
        {pendingChoices && (
          <div className="glass-card flex flex-wrap items-center gap-2 rounded-xl border-amber-500/40 px-4 py-3 text-xs no-print">
            <span className="text-amber-200">Ambiguous input — investigate as:</span>
            {pendingChoices.map((c, idx) => (
              <button
                key={c.type}
                onClick={() => startInvestigation(query, idx)}
                className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1 font-medium text-sky-200 hover:bg-sky-500/25"
              >
                {c.label}
              </button>
            ))}
          </div>
        )}

        {/* Professional 9-Tab Navigation */}
        <nav className="glass-panel flex flex-wrap gap-1 rounded-2xl p-1.5 no-print">
          {TABS.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`flex items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-medium transition ${
                  active ? 'bg-sky-500/20 text-sky-200 ring-1 ring-sky-400/40' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{t.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Active Workspace Tab */}
        <main>
          <AnimatePresence mode="wait">
            <motion.div
              key={tab}
              initial={state.cfg.reducedMotion ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={state.cfg.reducedMotion ? undefined : { opacity: 0, y: -4 }}
              transition={{ duration: 0.16 }}
            >
              {tab === 'overview' && (
                <OverviewTab
                  inv={curInv}
                  findings={activeFindings}
                  providers={providers}
                  gaps={gaps}
                  hasBackend={Boolean(state.cfg.backend.trim())}
                  onInvestigateValue={(val) => {
                    setQuery(val);
                    startInvestigation(val);
                  }}
                  onExpandGaps={async () => {
                    if (!curInv || !gaps?.length) return;
                    const qs = gaps.flatMap((g) => g.queries.map((q) => ({ category: g.category.slice(0, 60), query: q }))).slice(0, 6);
                    await runBackendGroup(curInv, ['srch'], () => backendJson(state.cfg, '/api/expand', 'POST', { queries: qs }));
                  }}
                />
              )}

              {tab === 'findings' && (
                <FindingsTab
                  target={curInv?.input || ''}
                  findings={activeFindings}
                  onStatusChange={(id, status: VerificationStatus) =>
                    setState((prev) => ({ ...prev, ev: prev.ev.map((f) => (f.id === id ? { ...f, status } : f)) }))
                  }
                  onDelete={(id) => setState((prev) => ({ ...prev, ev: prev.ev.filter((f) => f.id !== id) }))}
                  onCorrelate={handleCorrelate}
                />
              )}

              {tab === 'sources' && (
                <SourcesTab
                  cfg={state.cfg}
                  onToggleProvider={(id, enabled) =>
                    setState((prev) => ({
                      ...prev,
                      cfg: { ...prev.cfg, off: { ...prev.cfg.off, [id]: !enabled } },
                    }))
                  }
                />
              )}

              {tab === 'relationships' && (
                <RelationshipsTab
                  target={curInv?.input || ''}
                  findings={activeFindings}
                  corr={corr}
                  onCorrelate={handleCorrelate}
                />
              )}

              {tab === 'timeline' && <TimelineTab target={curInv?.input || ''} findings={activeFindings} />}

              {tab === 'media' && (
                <MediaTab
                  hasBackend={Boolean(state.cfg.backend.trim())}
                  frames={frames}
                  contactSheet={contactSheet}
                  findings={activeFindings}
                  onUpload={handleMediaUpload}
                  onInvestigateFrameText={(txt) => {
                    const clean = txt.slice(0, 120);
                    setQuery(clean);
                    startInvestigation(clean, 0);
                  }}
                  onAnalyzeMediaWithAI={(frameCtx) =>
                    handleRunAI('analyze', 'media', frameCtx || 'Analyze extracted media metadata, OCR text, and timestamped frames.')
                  }
                  onCompareHash={async (h1, h2) => {
                    if (!state.cfg.backend.trim()) {
                      notify('Set OSINT API URL in Settings for server hash comparison');
                      return null;
                    }
                    return backendJson(state.cfg, '/api/media/compare', 'POST', { hash_a: h1, hash_b: h2 });
                  }}
                />
              )}

              {tab === 'search' && (
                <SearchResultsTab
                  inv={curInv}
                  findings={activeFindings}
                  onImportResults={(engine, rawLines) => {
                    if (!curInv) return notify('Run an investigation first');
                    const parsed: Array<Omit<Finding, 'id' | 'inv' | 'entity' | 'ts'>> = [];
                    for (const line of rawLines.split('\n').map((x) => x.trim()).filter(Boolean).slice(0, 100)) {
                      const idx = line.lastIndexOf('|');
                      const title = idx >= 0 ? line.slice(0, idx).trim() : '';
                      const rawUrl = idx >= 0 ? line.slice(idx + 1).trim() : line;
                      try {
                        const u = new URL(rawUrl);
                        if (!/^https?:$/.test(u.protocol)) continue;
                        parsed.push(
                          makeFinding(
                            'web-result',
                            title || u.href,
                            engine,
                            u.href,
                            'import',
                            'Unverified',
                            'Low',
                            'Added by the analyst from a manual search; not collected by OBSYDRA',
                            'user-import'
                          )
                        );
                      } catch {
                        continue;
                      }
                    }
                    const added = addFindings(curInv, parsed);
                    setProviders((p) => ({ ...p, import: { status: parsed.length ? 'ok' : 'empty', count: added } }));
                    notify(`${parsed.length} valid URLs, ${added} new`);
                  }}
                />
              )}

              {tab === 'ai' && (
                <AiAnalystTab
                  inv={curInv}
                  hasAiBackend={Boolean(state.cfg.ai.trim())}
                  hasOsintBackend={Boolean(state.cfg.backend.trim())}
                  aiResult={state.ai && curInv && state.ai.inv === curInv.id ? state.ai : state.ai}
                  aiStatus={aiStatus}
                  onRunAI={handleRunAI}
                  onDeepInvestigate={handleDeepInvestigate}
                />
              )}

              {tab === 'reports' && (
                <ReportsTab
                  inv={curInv}
                  findings={activeFindings}
                  providers={providers}
                  corr={corr}
                  ai={state.ai}
                />
              )}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <HistoryModal
        open={histOpen}
        onClose={() => setHistOpen(false)}
        history={state.hist}
        allFindings={state.ev}
        serverItems={serverItems}
        onSelect={(inv) => {
          setCurInv(inv);
          setProviders({});
          setFrames([]);
          setContactSheet(null);
          setTab('overview');
        }}
        onDeleteLocal={(id) => {
          setState((prev) => ({
            ...prev,
            hist: prev.hist.filter((h) => h.id !== id),
            ev: prev.ev.filter((e) => e.inv !== id),
          }));
          if (curInv?.id === id) setCurInv(null);
        }}
        onSaveServer={async (id) => {
          const inv = state.hist.find((h) => h.id === id);
          if (!inv) return;
          try {
            await backendJson(state.cfg, `/api/investigations/${id}`, 'PUT', {
              investigation: inv,
              findings: state.ev.filter((e) => e.inv === id),
            });
            notify('Saved to server');
          } catch (e: any) {
            notify(e.message);
          }
        }}
        onRefreshServer={async () => {
          try {
            const d = await backendJson(state.cfg, '/api/investigations');
            setServerItems(d.items || []);
          } catch (e: any) {
            notify(e.message);
          }
        }}
        onLoadServer={async (id) => {
          try {
            const d = await backendJson(state.cfg, `/api/investigations/${id}`);
            setState((prev) => {
              const hist = prev.hist.some((h) => h.id === id) ? prev.hist : [d.investigation, ...prev.hist];
              const have = new Set(prev.ev.filter((e) => e.inv === id).map((e) => e.id));
              const extra = (d.findings || []).filter((f: any) => f?.id && !have.has(f.id)).map((f: any) => ({ ...f, inv: id }));
              return { ...prev, hist, ev: [...prev.ev, ...extra] };
            });
            setCurInv(d.investigation);
            notify('Loaded from server');
          } catch (e: any) {
            notify(e.message);
          }
        }}
        onDeleteServer={async (id) => {
          try {
            await backendJson(state.cfg, `/api/investigations/${id}`, 'DELETE');
            const d = await backendJson(state.cfg, '/api/investigations');
            setServerItems(d.items || []);
          } catch (e: any) {
            notify(e.message);
          }
        }}
      />

      <SettingsModal
        open={setOpen}
        onClose={() => setSetOpen(false)}
        cfg={state.cfg}
        onSave={(nextCfg) => {
          setState((prev) => ({ ...prev, cfg: nextCfg }));
          notify('Settings saved');
        }}
        onWipe={() => {
          localStorage.removeItem('obsydra');
          setState({ ev: [], hist: [], cfg: DEFAULT_CFG, ai: null });
          setCurInv(null);
          setProviders({});
          setFrames([]);
          notify('All local data deleted');
        }}
      />

      {toast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl border border-sky-400/50 bg-slate-900/95 px-4 py-2.5 text-xs text-sky-100 shadow-lg backdrop-blur">
          {toast}
        </div>
      )}
    </div>
  );
}
