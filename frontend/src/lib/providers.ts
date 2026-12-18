import type { AppConfig, ConfidenceLevel, Finding, VerificationStatus } from '../types';
import { USERNAME_TEMPLATES } from './dorks';

export interface ProviderMeta {
  id: string;
  name: string;
  docs: string;
  requiresBackend?: boolean;
  requiresKey?: boolean;
}

export const PROVIDERS_META: Record<string, ProviderMeta> = {
  dns: { id: 'dns', name: 'DNS-over-HTTPS (dns.google)', docs: 'https://developers.google.com/speed/public-dns/docs/doh/json' },
  rdap: { id: 'rdap', name: 'RDAP (rdap.org)', docs: 'https://about.rdap.org' },
  crt: { id: 'crt', name: 'Certificate Transparency (crt.sh)', docs: 'https://crt.sh' },
  wayback: { id: 'wayback', name: 'Wayback Machine', docs: 'https://archive.org/help/wayback_api.php' },
  mail: { id: 'mail', name: 'Email Posture (MX/SPF/DMARC/MTA-STS/BIMI)', docs: 'https://dns.google' },
  gravatar: { id: 'gravatar', name: 'Gravatar Public Profile (backend)', docs: 'https://docs.gravatar.com/', requiresBackend: true },
  ghu: { id: 'ghu', name: 'GitHub User API', docs: 'https://docs.github.com/rest' },
  gho: { id: 'gho', name: 'GitHub Org Candidates', docs: 'https://docs.github.com/rest' },
  gdelt: { id: 'gdelt', name: 'GDELT News (DOC 2.0)', docs: 'https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/' },
  users: { id: 'users', name: 'Username Engine (56+ platforms)', docs: '', requiresBackend: false },
  internetdb: { id: 'internetdb', name: 'Shodan InternetDB (backend)', docs: 'https://internetdb.shodan.io', requiresBackend: true },
  shodan: { id: 'shodan', name: 'Shodan Commercial API (backend key)', docs: 'https://developer.shodan.io/api', requiresBackend: true, requiresKey: true },
  vt: { id: 'vt', name: 'VirusTotal API (backend key)', docs: 'https://docs.virustotal.com/reference/overview', requiresBackend: true, requiresKey: true },
  censys: { id: 'censys', name: 'Censys API (backend key)', docs: 'https://search.censys.io/api', requiresBackend: true, requiresKey: true },
  securitytrails: { id: 'securitytrails', name: 'SecurityTrails API (backend key)', docs: 'https://docs.securitytrails.com/', requiresBackend: true, requiresKey: true },
  urlscan: { id: 'urlscan', name: 'urlscan.io API (backend key)', docs: 'https://urlscan.io/docs/api/', requiresBackend: true, requiresKey: true },
  projectdiscovery: { id: 'projectdiscovery', name: 'ProjectDiscovery Chaos API (backend key)', docs: 'https://docs.projectdiscovery.io/', requiresBackend: true, requiresKey: true },
  dnsdumpster: { id: 'dnsdumpster', name: 'DNSDumpster API (backend key)', docs: 'https://dnsdumpster.com/', requiresBackend: true, requiresKey: true },
  site: { id: 'site', name: 'Target Homepage + security.txt (opt-in)', docs: '', requiresBackend: true },
  wd: { id: 'wd', name: 'Wikidata Entity Search (backend)', docs: 'https://www.wikidata.org/w/api.php', requiresBackend: true },
  srch: { id: 'srch', name: 'Search APIs (Brave / Google / Bing / News)', docs: 'https://api-dashboard.search.brave.com/documentation', requiresBackend: true },
  mhash: { id: 'mhash', name: 'File Hashes & Image Properties (backend)', docs: '', requiresBackend: true },
  exif: { id: 'exif', name: 'EXIF & GPS Metadata (backend)', docs: '', requiresBackend: true },
  probe: { id: 'probe', name: 'Video Metadata — ffprobe (backend)', docs: 'https://ffmpeg.org/ffprobe.html', requiresBackend: true },
  frames: { id: 'frames', name: 'Keyframes & Contact Sheet — ffmpeg (backend)', docs: 'https://ffmpeg.org/', requiresBackend: true },
  ocr: { id: 'ocr', name: 'OCR — Tesseract (backend)', docs: 'https://github.com/tesseract-ocr/tesseract', requiresBackend: true },
  import: { id: 'import', name: 'Analyst-Imported Search Results', docs: '' },
  file: { id: 'file', name: 'Local File Analysis (in-browser)', docs: '' },
};

export function makeFinding(
  type: string,
  value: string,
  source: string,
  url: string,
  provider: string,
  status: VerificationStatus = 'Observed',
  conf: ConfidenceLevel = 'High',
  why = 'Returned directly by the provider at collection time',
  method = 'passive'
): Omit<Finding, 'id' | 'inv' | 'entity' | 'ts'> {
  return {
    type,
    value: String(value).slice(0, 500),
    source,
    url,
    provider,
    status,
    conf,
    why,
    method,
    ai: false,
  };
}

const E = encodeURIComponent;

export async function fetchJson(url: string, allow404 = false): Promise<any> {
  const r = await fetch(url, { signal: AbortSignal.timeout(12000) });
  if (r.status === 404 && allow404) return null;
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

export async function backendJson(cfg: AppConfig, path: string, method = 'GET', body?: unknown): Promise<any> {
  const base = cfg.backend.replace(/\/+$/, '');
  const headers: Record<string, string> = {};
  if (cfg.token) headers.Authorization = `Bearer ${cfg.token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(base + path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(90000),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : d.error || `HTTP ${r.status}`);
  return d;
}

export async function uploadMedia(cfg: AppConfig, file: File, ocr: boolean, maxFrames: number, sceneThreshold: number): Promise<any> {
  const base = cfg.backend.replace(/\/+$/, '');
  const fd = new FormData();
  fd.append('file', file);
  fd.append('ocr', String(ocr));
  fd.append('max_frames', String(maxFrames));
  fd.append('scene_threshold', String(sceneThreshold));
  fd.append('skip', Object.keys(cfg.off).filter((k) => cfg.off[k]).join(','));
  const headers: Record<string, string> = {};
  if (cfg.token) headers.Authorization = `Bearer ${cfg.token}`;
  const r = await fetch(base + '/api/media', {
    method: 'POST',
    headers,
    body: fd,
    signal: AbortSignal.timeout(180000),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : `HTTP ${r.status}`);
  return d;
}

// Browser-native fallback collectors (used when backend URL is not configured)
const DNS_TYPES: Record<string, number> = { A: 1, AAAA: 28, NS: 2, MX: 15, TXT: 16, CAA: 257, SOA: 6 };

export const dnsQuery = (name: string, type: string) =>
  fetchJson(`https://dns.google/resolve?name=${E(name)}&type=${E(type)}`);

export async function collectDns(domain: string) {
  const parts = await Promise.all(
    Object.keys(DNS_TYPES).map(async (t) => {
      const res = await dnsQuery(domain, t);
      return (res.Answer || [])
        .filter((a: any) => a.type === DNS_TYPES[t] || (t === 'A' && a.type === 5))
        .map((a: any) => makeFinding(`dns-${t}`, a.data, 'Google DoH', `https://dns.google/resolve?name=${E(domain)}&type=${t}`, 'dns'));
    })
  );
  return parts.flat();
}

export async function collectRdapDomain(domain: string) {
  const u = `https://rdap.org/domain/${E(domain)}`;
  const r = await fetchJson(u);
  const out = [];
  for (const s of r.status || []) out.push(makeFinding('rdap-status', s, 'RDAP', u, 'rdap'));
  for (const ev of r.events || []) out.push(makeFinding(`rdap-${String(ev.eventAction).replace(/\s/g, '-')}`, ev.eventDate, 'RDAP', u, 'rdap'));
  for (const ns of r.nameservers || []) out.push(makeFinding('rdap-ns', ns.ldhName, 'RDAP', u, 'rdap'));
  for (const ent of r.entities || []) {
    if ((ent.roles || []).includes('registrar')) {
      const fn = (ent.vcardArray?.[1] || []).find((v: any) => v[0] === 'fn');
      if (fn) out.push(makeFinding('rdap-registrar', fn[3], 'RDAP', u, 'rdap'));
    }
  }
  return out;
}

export async function collectRdapIp(ip: string) {
  const u = `https://rdap.org/ip/${E(ip)}`;
  const r = await fetchJson(u);
  const fields: Array<[string, string]> = [
    ['network', r.name || ''],
    ['range', r.startAddress ? `${r.startAddress} – ${r.endAddress}` : ''],
    ['country', r.country || ''],
    ['handle', r.handle || ''],
    ['type', r.type || ''],
  ];
  return fields.filter(([, v]) => Boolean(v)).map(([k, v]) => makeFinding(`rdap-ip-${k}`, v, 'RDAP', u, 'rdap'));
}

export async function collectPtr(ip: string) {
  if (ip.includes(':')) return [];
  const rev = ip.split('.').reverse().join('.') + '.in-addr.arpa';
  const res = await dnsQuery(rev, 'PTR');
  return (res.Answer || [])
    .filter((a: any) => a.type === 12)
    .map((a: any) => makeFinding('reverse-dns', a.data, 'Google DoH', `https://dns.google/resolve?name=${E(rev)}&type=PTR`, 'dns'));
}

export async function collectCrt(domain: string) {
  const rows = await fetchJson(`https://crt.sh/?q=${E('%.' + domain)}&output=json`);
  const names = new Set<string>();
  for (const c of rows || []) {
    for (let n of String(c.name_value || '').split('\n')) {
      n = n.trim().toLowerCase().replace(/^\*\./, '');
      if (n === domain || n.endsWith('.' + domain)) names.add(n);
    }
  }
  return [...names]
    .sort()
    .slice(0, 300)
    .map((n) => makeFinding('subdomain', n, 'crt.sh (CT logs)', `https://crt.sh/?q=${E(domain)}`, 'crt', 'Observed', 'Medium', 'Name appears in a public certificate; the host may no longer exist'));
}

export async function collectWayback(domain: string) {
  const r = await fetchJson(`https://archive.org/wayback/available?url=${E(domain)}`);
  const c = r.archived_snapshots?.closest;
  return c ? [makeFinding('wayback-snapshot', `${c.timestamp} ${c.url}`, 'Internet Archive', c.url, 'wayback')] : [];
}

export async function collectMail(email: string) {
  const d = email.split('@')[1].toLowerCase();
  const q = (n: string, t: string) => `https://dns.google/resolve?name=${E(n)}&type=${t}`;
  const out = [
    makeFinding('email-syntax', `Syntactically valid: ${email}`, 'Local validation', '', 'mail', 'Observed', 'High', 'Pattern check only; does not prove the mailbox exists'),
    makeFinding('email-domain', d, 'Local parsing', '', 'mail'),
  ];
  const [mx, tx, dm, ms] = await Promise.all([dnsQuery(d, 'MX'), dnsQuery(d, 'TXT'), dnsQuery('_dmarc.' + d, 'TXT'), dnsQuery('_mta-sts.' + d, 'TXT')]);
  (mx.Answer || []).filter((a: any) => a.type === 15).forEach((a: any) => out.push(makeFinding('email-mx', a.data, 'Google DoH', q(d, 'MX'), 'mail')));
  const spf = (tx.Answer || []).filter((a: any) => /v=spf1/i.test(a.data));
  out.push(makeFinding('email-spf', spf.length ? spf[0].data : 'No SPF record found', 'Google DoH', q(d, 'TXT'), 'mail'));
  const dc = (dm.Answer || []).filter((a: any) => /v=DMARC1/i.test(a.data));
  out.push(makeFinding('email-dmarc', dc.length ? dc[0].data : 'No DMARC record found', 'Google DoH', q('_dmarc.' + d, 'TXT'), 'mail'));
  (ms.Answer || []).filter((a: any) => /v=STSv1/i.test(a.data)).forEach((a: any) => out.push(makeFinding('email-mta-sts', a.data, 'Google DoH', q('_mta-sts.' + d, 'TXT'), 'mail')));
  return out;
}

export async function collectGithubUser(u: string) {
  const r = await fetchJson(`https://api.github.com/users/${E(u)}`, true);
  if (!r) return [];
  const pairs: Array<[string, unknown]> = [
    ['account', `${r.login} (${r.type})`],
    ['created', r.created_at],
    ['public-repos', r.public_repos],
    ['company', r.company],
    ['website', r.blog],
  ];
  return pairs
    .filter(([, v]) => v !== null && v !== '' && v !== undefined)
    .map(([k, v]) => makeFinding(`github-${k}`, String(v), 'GitHub API', r.html_url, 'ghu', 'Observed', 'High', 'Account exists. The same username elsewhere is NOT proof of the same person'));
}

export async function collectGithubOrg(q: string) {
  const r = await fetchJson(`https://api.github.com/search/users?q=${E(q + ' type:org')}&per_page=8`);
  return (r.items || []).map((o: any) =>
    makeFinding('github-org-candidate', o.login, 'GitHub API', o.html_url, 'gho', 'Unverified', 'Low', 'Name match only — confirm the org belongs to the target via its website/domain')
  );
}

export async function collectGdelt(q: string) {
  const r = await fetchJson(`https://api.gdeltproject.org/api/v2/doc/doc?query=${E('"' + q + '"')}&mode=artlist&maxrecords=15&format=json&sort=datedesc`);
  return (r.articles || []).map((a: any) =>
    makeFinding('news', `${a.title} (${a.domain}, ${a.seendate})`, a.domain, a.url, 'gdelt', 'Unverified', 'Low', 'Keyword match; relevance and entity identity unconfirmed')
  );
}

export function collectUsernameTemplates(u: string, customRaw: string) {
  const custom = customRaw
    .split('\n')
    .map((l) => l.split('|').map((x) => x.trim()))
    .filter((p) => /^https?:\/\/.*\{u\}/.test(p[1] || ''))
    .map(([n, t]): [string, string, string] => [n, t, 'custom']);

  return [...USERNAME_TEMPLATES, ...custom].map(([name, tmpl, cat]) => {
    const url = tmpl.replaceAll('{u}', E(u));
    const f = makeFinding(
      'profile-candidate',
      `${name}: ${url}`,
      name,
      url,
      'users',
      'Unverified',
      'Low',
      'URL built from a template. A browser cannot read cross-site status without a backend — open the link to check'
    );
    f.category = cat;
    return f;
  });
}
