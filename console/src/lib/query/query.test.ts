import { describe, expect, it } from 'vitest';
import { createRng } from '../random';
import {
  applySuggestion,
  compileQuery,
  completionContext,
  parseQuery,
  suggest,
  type FieldDescriptor,
  type QuerySchema,
} from '.';

interface Rec {
  ip: string;
  port: number;
  severity: string;
  vulns: string[];
  ua: string;
  degraded: boolean;
  at: string;
}

const schema: QuerySchema<Rec> = {
  fields: {
    'source.ip': { type: 'ip', get: (r) => r.ip },
    'destination.port': { type: 'number', get: (r) => r.port },
    severity: { type: 'keyword', get: (r) => r.severity },
    'rshoney.attribution.vuln': { type: 'keyword', get: (r) => r.vulns },
    'user_agent.original': { type: 'text', get: (r) => r.ua },
    degraded: { type: 'boolean', get: (r) => r.degraded },
    '@timestamp': { type: 'date', get: (r) => r.at },
  },
  freeText: (r) => [r.ip, r.ua, ...r.vulns],
};

const fields: FieldDescriptor[] = [
  { name: 'source.ip', type: 'ip', description: 'Source address' },
  { name: 'destination.port', type: 'number', description: 'Port' },
  {
    name: 'severity',
    type: 'keyword',
    description: 'Severity',
    values: ['critical', 'high', 'medium', 'low', 'info'],
  },
  { name: 'rshoney.attribution.vuln', type: 'keyword', description: 'CVE' },
  { name: 'user_agent.original', type: 'text', description: 'UA' },
  { name: 'degraded', type: 'boolean', description: 'Degraded' },
  { name: '@timestamp', type: 'date', description: 'Time' },
];

const recs: Rec[] = [
  {
    ip: '203.0.113.5',
    port: 443,
    severity: 'high',
    vulns: ['CVE-2024-21762'],
    ua: 'Mozilla/5.0 zgrab',
    degraded: false,
    at: '2026-12-14T03:00:00Z',
  },
  {
    ip: '198.51.100.7',
    port: 22,
    severity: 'low',
    vulns: [],
    ua: 'SSH-2.0-Go',
    degraded: true,
    at: '2026-12-13T03:00:00Z',
  },
  {
    ip: '203.0.113.200',
    port: 8443,
    severity: 'critical',
    vulns: ['CVE-2023-4966', 'CVE-2024-21762'],
    ua: 'curl/8.5',
    degraded: false,
    at: '2026-12-14T05:00:00Z',
  },
];

function run(q: string): string[] {
  const { ast, errors } = parseQuery(q, fields);
  expect(errors.filter((e) => e.severity === 'error')).toEqual([]);
  const pred = compileQuery(ast, schema);
  return recs.filter(pred).map((r) => r.ip);
}

describe('query language', () => {
  it('matches everything when empty', () => {
    expect(run('')).toHaveLength(3);
  });

  it('supports field terms, implicit AND, OR, NOT and parentheses', () => {
    expect(run('severity:high')).toEqual(['203.0.113.5']);
    expect(run('rshoney.attribution.vuln:CVE-2024-21762 severity:critical')).toEqual([
      '203.0.113.200',
    ]);
    expect(run('severity:high OR severity:low')).toEqual(['203.0.113.5', '198.51.100.7']);
    expect(run('-severity:low')).toEqual(['203.0.113.5', '203.0.113.200']);
    expect(run('NOT (severity:low OR severity:critical)')).toEqual(['203.0.113.5']);
  });

  it('supports comparisons, CIDR, wildcards, booleans, dates and free text', () => {
    expect(run('destination.port:>=443')).toEqual(['203.0.113.5', '203.0.113.200']);
    expect(run('source.ip:203.0.113.0/25')).toEqual(['203.0.113.5']);
    expect(run('source.ip:203.0.113.*')).toEqual(['203.0.113.5', '203.0.113.200']);
    expect(run('user_agent.original:zgrab')).toEqual(['203.0.113.5']);
    expect(run('rshoney.attribution.vuln:CVE-2023-*')).toEqual(['203.0.113.200']);
    expect(run('degraded:true')).toEqual(['198.51.100.7']);
    expect(run('@timestamp:>2026-12-14T00:00:00Z')).toEqual(['203.0.113.5', '203.0.113.200']);
    expect(run('curl')).toEqual(['203.0.113.200']);
    expect(run('user_agent.original:"SSH-2.0-Go"')).toEqual(['198.51.100.7']);
    expect(run('source.ip:*')).toHaveLength(3);
  });

  it('reports errors with positions', () => {
    const r = parseQuery('nope:1 severity:extreme destination.port:abc (severity:high', fields);
    const messages = r.errors.map((e) => e.message);
    expect(messages).toContain('Unknown field "nope"');
    expect(messages.some((m) => m.startsWith('"extreme" is not a value of "severity"'))).toBe(true);
    expect(messages).toContain('"destination.port" expects a number');
    expect(messages).toContain('Missing closing parenthesis');
    expect(parseQuery('a:"open').errors[0]?.message).toBe('Unterminated quoted value');
    expect(parseQuery('a) b').errors[0]?.message).toBe('Unmatched closing parenthesis');
  });

  it('never throws on arbitrary input', () => {
    const rng = createRng(42);
    const pieces = [
      '(',
      ')',
      '"',
      ':',
      '-',
      'OR',
      'AND',
      'NOT',
      ' ',
      'a',
      'severity',
      '>=',
      '*',
      '\\',
      'source.ip',
    ];
    for (let i = 0; i < 500; i++) {
      let q = '';
      for (let j = 0; j < rng.int(0, 30); j++) q += rng.pick(pieces);
      const { ast } = parseQuery(q, fields);
      expect(() => recs.filter(compileQuery(ast, schema))).not.toThrow();
    }
    expect(() => parseQuery('('.repeat(10_000))).not.toThrow();
  });
});

describe('completion', () => {
  it('suggests fields, then values', () => {
    let ctx = completionContext('sev', 3);
    expect(ctx.kind).toBe('field');
    const s = suggest(ctx, fields);
    expect(s[0]?.label).toBe('severity');
    let applied = applySuggestion('sev', ctx, s[0]!);
    expect(applied).toEqual({ query: 'severity:', cursor: 9 });

    ctx = completionContext(applied.query, applied.cursor);
    expect(ctx).toMatchObject({ kind: 'value', field: 'severity', prefix: '' });
    const values = suggest(ctx, fields).map((x) => x.label);
    expect(values).toEqual(['critical', 'high', 'medium', 'low', 'info']);
    applied = applySuggestion(applied.query, ctx, suggest(ctx, fields)[1]!);
    expect(applied.query).toBe('severity:high ');
  });

  it('completes the middle of a query and dotted segments', () => {
    const q = 'severity:high ip source.port:1';
    const ctx = completionContext(q, 16);
    expect(ctx.prefix).toBe('ip');
    expect(suggest(ctx, fields).map((s) => s.label)).toContain('source.ip');
    const ctx2 = completionContext('severity:hi', 11);
    expect(suggest(ctx2, fields).map((s) => s.label)).toEqual(['high']);
  });
});
