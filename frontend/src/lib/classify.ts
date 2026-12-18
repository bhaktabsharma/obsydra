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
