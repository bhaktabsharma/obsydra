import type { Classification } from '../types';

export function safeHref(url: string): string {
  return /^https?:\/\//i.test(url) ? url : '#';
}

export function csvCell(v: unknown): string {
  let s = String(v ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  return '"' + s.replace(/"/g, '""') + '"';
}

export function classifyInput(raw: string): Classification[] {
  const v = raw.trim();
  if (!v) return [];

  if (/^https?:\/\//i.test(v)) {
    try {
      const u = new URL(v);
      return [{ type: 'domain', value: u.hostname.toLowerCase(), label: `Domain (${u.hostname.toLowerCase()})` }];
    } catch {
      return [{ type: 'query', value: v, label: 'Research query' }];
    }
  }

  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) {
    return [{ type: 'email', value: v.toLowerCase(), label: 'Email address' }];
  }

  const isIPv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(v) && v.split('.').every((n) => Number(n) <= 255);
  const isIPv6 = /^[0-9a-f:]+$/i.test(v) && v.includes(':');
  if (isIPv4 || isIPv6) {
    return [{ type: 'ip', value: v, label: 'IP address' }];
  }

  if (/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(v)) {
    return [{ type: 'domain', value: v.toLowerCase(), label: 'Domain' }];
  }

  if (/^@?[\w.-]{3,32}$/.test(v)) {
    const clean = v.replace(/^@/, '');
    return [
      { type: 'username', value: clean, label: `Username (@${clean})` },
      { type: 'company', value: v, label: `Company / Entity (${v})` },
    ];
  }

  return [
    { type: 'company', value: v, label: `Company / Research (${v})` },
    { type: 'query', value: v, label: 'Public web query' },
  ];
}

export interface ParsedAiMission {
  target: string;
  targetType: Classification['type'];
  wantPhotos: boolean;
  wantVideos: boolean;
  wantDocs: boolean;
  wantNews: boolean;
  verifiedOnly: boolean;
  extraQueries: Array<{ category: string; query: string }>;
}

export function parseNaturalOsintPrompt(prompt: string): ParsedAiMission {
  const lower = prompt.toLowerCase();
  const wantPhotos = /\b(photo|photos|image|images|pic|pics|picture|pictures)\b/.test(lower);
  const wantVideos = /\b(video|videos|vid|vids|youtube|clip|clips)\b/.test(lower);
  const wantDocs = /\b(doc|docs|document|documents|pdf|files|leak|leaks|report|reports)\b/.test(lower);
  const wantNews = /\b(news|article|articles|press|media)\b/.test(lower);
  const verifiedOnly = /\b(verified|correct|confirmed|only observed|high confidence)\b/.test(lower);

  let target = '';
  let targetType: Classification['type'] = 'query';

  const emailM = prompt.match(/[^\s@]+@[^\s@]+\.[^\s@]{2,}/);
  const urlM = prompt.match(/https?:\/\/[^\s"'<>]+/i);
  const ipM = prompt.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  const domainM = prompt.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b/i);
  const atUserM = prompt.match(/@([\w.-]{2,32})/);
  const kwUserM = prompt.match(/\b(?:username|user|handle|account|profile)\s*(?:is|:|=)?\s*["']?([a-zA-Z0-9._-]{2,40})["']?/i);
  const quoteM = prompt.match(/["']([^"']{2,100})["']/);

  if (emailM) {
    target = emailM[0].toLowerCase();
    targetType = 'email';
  } else if (urlM) {
    try {
      target = new URL(urlM[0]).hostname.toLowerCase();
      targetType = 'domain';
    } catch {
      target = urlM[0];
    }
  } else if (ipM && ipM[0].split('.').every((n) => Number(n) <= 255)) {
    target = ipM[0];
    targetType = 'ip';
  } else if (atUserM) {
    target = atUserM[1];
    targetType = 'username';
  } else if (kwUserM) {
    target = kwUserM[1];
    targetType = 'username';
  } else if (domainM && !/^(e\.g|i\.e)$/i.test(domainM[0])) {
    target = domainM[0].toLowerCase();
    targetType = 'domain';
  } else if (quoteM) {
    const c = classifyInput(quoteM[1]);
    target = c[0]?.value || quoteM[1];
    targetType = c[0]?.type || 'query';
  } else {
    const cleaned = prompt
      .replace(/\b(find|everything|all|info|information|about|on|for|this|the|only|verified|correct|with|and|or|photos|vids|videos|docs|documents|images|check|search|crawl|investigate)\b/gi, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    const fallback = cleaned || prompt.trim().slice(0, 120);
    const c = classifyInput(fallback);
    target = c[0]?.value || fallback;
    targetType = c[0]?.type || 'query';
  }

  const extraQueries: Array<{ category: string; query: string }> = [];
  if (target) {
    if (wantDocs) {
      extraQueries.push({ category: 'Public documents', query: `"${target}" (filetype:pdf OR filetype:docx OR filetype:xlsx)` });
    }
    if (wantVideos) {
      extraQueries.push({ category: 'Video platforms', query: `"${target}" (site:youtube.com OR site:vimeo.com OR site:tiktok.com)` });
    }
    if (wantPhotos) {
      extraQueries.push({ category: 'Image & visual hosts', query: `"${target}" (site:flickr.com OR site:imgur.com OR site:unsplash.com OR site:instagram.com)` });
    }
    if (wantNews) {
      extraQueries.push({ category: 'News & press', query: `"${target}" news` });
    }
  }

  return { target, targetType, wantPhotos, wantVideos, wantDocs, wantNews, verifiedOnly, extraQueries };
}
