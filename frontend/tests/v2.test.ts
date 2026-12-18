import { describe, expect, test } from 'vitest';
import { classifyInput, csvCell, parseNaturalOsintPrompt, safeHref } from '../src/lib/classify';
import { buildCsvReport, buildJsonReport, buildMarkdownReport, extractTimeline } from '../src/lib/reports';
import { buildDorks, buildSpecialistTools, USERNAME_TEMPLATES } from '../src/lib/dorks';
import type { Finding, Investigation } from '../src/types';

describe('OBSYDRA V2 frontend core', () => {
  test('universal input classifier handles domain, URL, IP, email, username, and company', () => {
    expect(classifyInput('example.org')[0]).toMatchObject({ type: 'domain', value: 'example.org' });
    expect(classifyInput('https://www.Example.org/path?q=1')[0]).toMatchObject({ type: 'domain', value: 'www.example.org' });
    expect(classifyInput('alice@example.org')[0]).toMatchObject({ type: 'email', value: 'alice@example.org' });
    expect(classifyInput('93.184.216.34')[0]).toMatchObject({ type: 'ip', value: '93.184.216.34' });
    expect(classifyInput('2001:4860:4860::8888')[0]).toMatchObject({ type: 'ip' });
    expect(classifyInput('999.1.1.1')[0].type).toBe('username');
    expect(classifyInput('torvalds').map((c) => c.type)).toEqual(['username', 'company']);
    expect(classifyInput('Acme Corporation Ltd')[0].type).toBe('company');
  });

  test('URL safety and CSV formula injection protection', () => {
    expect(safeHref('javascript:alert(1)')).toBe('#');
    expect(safeHref('https://example.org/a')).toBe('https://example.org/a');
    expect(csvCell('=cmd|calc')).toBe('"\'=cmd|calc"');
    expect(csvCell('normal "value"')).toBe('"normal ""value"""');
  });

  test('reports include scope, provenance, timeline, failures, and limitations', () => {
    const inv: Investigation = {
      id: 'inv1',
      input: 'example.org',
      types: ['domain'],
      ts: '2026-12-18T12:00:00Z',
      dup: 1,
    };
    const findings: Finding[] = [
      {
        id: 'f1',
        inv: 'inv1',
        entity: 'example.org',
        type: 'dns-A',
        value: '93.184.216.34',
        source: 'Google DoH',
        url: 'https://dns.google/resolve?name=example.org',
        provider: 'dns',
        status: 'Observed',
        conf: 'High',
        why: 'Returned directly by Google DoH',
        ts: '2026-12-18T12:00:01Z',
        method: 'passive',
        ai: false,
      },
      {
        id: 'f2',
        inv: 'inv1',
        entity: 'example.org',
        type: 'rdap-registration',
        value: '1995-08-14T04:00:00Z',
        source: 'RDAP',
        url: 'https://rdap.org/domain/example.org',
        provider: 'rdap',
        status: 'Observed',
        conf: 'High',
        why: 'RDAP registration event',
        ts: '2026-12-18T12:00:02Z',
        method: 'passive',
        ai: false,
      },
    ];
    const md = buildMarkdownReport(inv, findings, { dns: { status: 'ok', count: 1 }, crt: { status: 'failed', detail: 'HTTP 503' } }, null, null);
    expect(md).toContain('## Provider Coverage');
    expect(md).toContain('## Provider Failures, Skipped & Unavailable');
    expect(md).toContain('1995-08-14');
    expect(md).toContain('## Investigation Limitations');

    const json = JSON.parse(buildJsonReport(inv, findings, {}, null, null));
    expect(json.schema).toBe('obsydra-v2-report');
    expect(json.timeline).toHaveLength(1);

    const csv = buildCsvReport(findings);
    expect(csv).toContain('93.184.216.34');
    expect(extractTimeline(findings)).toHaveLength(1);
  });

  test('dorks, specialist tools, and expanded username templates', () => {
    expect(buildDorks('domain', 'example.org').length).toBeGreaterThanOrEqual(4);
    expect(buildSpecialistTools('ip', '1.1.1.1').length).toBeGreaterThanOrEqual(4);
    expect(USERNAME_TEMPLATES.length).toBeGreaterThanOrEqual(35);
  });

  test('natural-language AI mission parser extracts target, media/doc flags, and dorks', () => {
    const m = parseNaturalOsintPrompt('find everything on username torvalds only verified with photos vids docs');
    expect(m.target).toBe('torvalds');
    expect(m.targetType).toBe('username');
    expect(m.wantPhotos).toBe(true);
    expect(m.wantVideos).toBe(true);
    expect(m.wantDocs).toBe(true);
    expect(m.verifiedOnly).toBe(true);
    expect(m.extraQueries.length).toBe(3);
  });
});
