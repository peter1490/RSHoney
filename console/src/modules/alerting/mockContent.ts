/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Illustrative detection content for the alerting mock: rule text generated from a draft's
 * structured conditions (Sigma, Suricata, YARA), conditions derived from a session, and the
 * in-memory matching used by draft tests and rule back-tests. The real generators and testers
 * live in the API (`crates/rsh-api/src/modules/detection/render.rs`) and the lab; nothing here
 * was run through `sigma-cli`, `suricata -T` or `yarac`. Every value is escaped, so a hostile
 * condition stays inside its quotes.
 */

import type { MockSession } from '@/api/mock/world';
import type * as S from '@/api/schemas';

/** Fields each format can express (assumed after the API's README; a field outside is refused). */
export const FORMAT_FIELDS: Record<S.DraftFormat, readonly S.DraftField[]> = {
  sigma: [
    'http.uri',
    'http.method',
    'http.user_agent',
    'http.host',
    'http.request_body',
    'source.ip',
    'destination.port',
    'ssh.command',
  ],
  suricata: [
    'http.uri',
    'http.method',
    'http.user_agent',
    'http.host',
    'http.request_body',
    'source.ip',
    'destination.port',
    'file.content',
  ],
  yara: ['http.request_body', 'file.content', 'ssh.command'],
};

const SIGMA_FIELD: Record<S.DraftField, string> = {
  'http.uri': 'url.original',
  'http.method': 'http.request.method',
  'http.user_agent': 'user_agent.original',
  'http.host': 'url.domain',
  'http.request_body': 'http.request.body.content',
  'source.ip': 'source.ip',
  'destination.port': 'destination.port',
  'ssh.command': 'process.command_line',
  'file.content': 'file.content',
};

const SURICATA_BUFFER: Partial<Record<S.DraftField, string>> = {
  'http.uri': 'http.uri',
  'http.method': 'http.method',
  'http.user_agent': 'http.user_agent',
  'http.host': 'http.host',
  'http.request_body': 'http.request_body',
  'file.content': 'file.data',
};

function bytesOf(c: S.DraftCondition): number[] {
  if (c.value_hex) {
    const hex = c.value_hex.replace(/\s+/g, '');
    const out: number[] = [];
    for (let i = 0; i + 1 < hex.length; i += 2) out.push(Number.parseInt(hex.slice(i, i + 2), 16));
    return out.filter((n) => Number.isFinite(n));
  }
  return [...new TextEncoder().encode(c.value ?? '')];
}

const hex2 = (b: number) => b.toString(16).padStart(2, '0');

/** Printable ASCII kept, quote and backslash escaped, everything else `\xNN`. */
function quoted(bytes: readonly number[], extra = ''): string {
  let s = '';
  for (const b of bytes) {
    const ch = String.fromCharCode(b);
    if (b >= 0x20 && b < 0x7f && ch !== '"' && ch !== '\\' && !extra.includes(ch)) s += ch;
    else s += `\\x${hex2(b)}`;
  }
  return s;
}

/** Suricata `content`: `|XX|` for `" ; \ |` and every non-printable byte. */
function suricataContent(bytes: readonly number[]): string {
  let s = '';
  for (const b of bytes) {
    const ch = String.fromCharCode(b);
    if (b >= 0x20 && b < 0x7f && !'";\\|'.includes(ch)) s += ch;
    else s += `|${hex2(b).toUpperCase()}|`;
  }
  return s;
}

function printable(text: string, max = 120): string {
  return [...text]
    .map((c) => (c >= ' ' && c <= '~' && c !== '"' && c !== ';' && c !== '\\' ? c : ' '))
    .join('')
    .slice(0, max);
}

/** The rule text of a draft. Throws a message when the format cannot express a condition. */
export function renderDraft(d: {
  id: string;
  name: string;
  format: S.DraftFormat;
  severity: S.Severity;
  conditions: readonly S.DraftCondition[];
  attack: readonly string[];
  description: string | null;
  sid: number;
  definitionRevision: number;
}): string {
  const unsupported = d.conditions.find((c) => !FORMAT_FIELDS[d.format].includes(c.field));
  if (unsupported) throw new Error(`${d.format} cannot express \`${unsupported.field}\``);
  if (d.format === 'sigma') {
    const lines = [
      `title: "${quoted(bytesOf({ field: 'http.uri', value: d.name }))}"`,
      `id: ${d.id}`,
      'status: experimental',
      ...(d.description
        ? [`description: "${quoted(bytesOf({ field: 'http.uri', value: d.description }))}"`]
        : []),
      'logsource:',
      '  product: rshoney',
      'detection:',
      '  selection:',
      ...d.conditions.map((c) => {
        const op = c.op ?? 'contains';
        const mod =
          op === 'equals'
            ? ''
            : `|${op === 'starts_with' ? 'startswith' : op === 'ends_with' ? 'endswith' : 'contains'}`;
        const value = quoted(bytesOf(c), '*?');
        return `    ${SIGMA_FIELD[c.field]}${mod}: "${value}"`;
      }),
      '  condition: selection',
      `level: ${d.severity === 'informational' ? 'informational' : d.severity}`,
      ...(d.attack.length
        ? ['tags:', ...d.attack.map((t) => `  - attack.${t.toLowerCase()}`)]
        : []),
    ];
    return `${lines.join('\n')}\n`;
  }
  if (d.format === 'suricata') {
    const proto = d.conditions.some((c) => SURICATA_BUFFER[c.field]?.startsWith('http'))
      ? 'http'
      : 'tcp';
    const src = d.conditions.find((c) => c.field === 'source.ip')?.value ?? 'any';
    const port = d.conditions.find((c) => c.field === 'destination.port')?.value ?? 'any';
    const options = d.conditions
      .filter((c) => SURICATA_BUFFER[c.field])
      .map(
        (c) =>
          `${SURICATA_BUFFER[c.field]}; content:"${suricataContent(bytesOf(c))}";${c.nocase ? ' nocase;' : ''}`,
      );
    return `alert ${proto} ${printable(src, 64)} any -> any ${printable(port, 8)} (msg:"${printable(d.name)}"; flow:to_server,established; ${options.join(' ')} sid:${d.sid}; rev:${d.definitionRevision};)\n`;
  }
  const strings = d.conditions.map(
    (c, i) => `    $s${i} = "${quoted(bytesOf(c))}"${c.nocase ? ' nocase' : ''}`,
  );
  return [
    `rule rshoney_draft_${d.sid} : rshoney_draft`,
    '{',
    '  meta:',
    `    description = "${printable(d.name)}"`,
    `    severity = "${d.severity}"`,
    '  strings:',
    ...strings,
    '  condition:',
    '    all of them',
    '}',
    '',
  ].join('\n');
}

/** Conditions derived from a session (the API derives them when a draft names only its session). */
export function deriveConditions(s: MockSession, format: S.DraftFormat): S.DraftCondition[] {
  const all: S.DraftCondition[] = [];
  const url = s.facets.urls[0];
  if (url) all.push({ field: 'http.uri', op: 'contains', value: url.slice(0, 200) });
  const command = s.facets.commands[0];
  if (command) all.push({ field: 'ssh.command', op: 'contains', value: command.slice(0, 200) });
  if (s.summary.source_ip)
    all.push({ field: 'source.ip', op: 'equals', value: s.summary.source_ip });
  return all.filter((c) => FORMAT_FIELDS[format].includes(c.field)).slice(0, 2);
}

function compare(haystack: string, c: S.DraftCondition): boolean {
  const needle = c.value ?? '';
  const a = c.nocase ? haystack.toLowerCase() : haystack;
  const b = c.nocase ? needle.toLowerCase() : needle;
  switch (c.op ?? 'contains') {
    case 'equals':
      return a === b;
    case 'starts_with':
      return a.startsWith(b);
    case 'ends_with':
      return a.endsWith(b);
    default:
      return a.includes(b);
  }
}

/** Whether the in-memory tester can evaluate a condition (it cannot see bodies or files). */
export function evaluable(c: S.DraftCondition): boolean {
  return c.value_hex == null && c.field !== 'http.request_body' && c.field !== 'file.content';
}

/** Whether a session matches every condition, over the facets the world keeps. */
export function matchesSession(s: MockSession, conditions: readonly S.DraftCondition[]): boolean {
  return conditions.every((c) => {
    switch (c.field) {
      case 'http.uri':
        return s.facets.urls.some((u) => compare(u, c));
      case 'http.method':
        return s.facets.methods.some((m) => compare(m, c));
      case 'http.user_agent':
        return s.facets.userAgents.some((u) => compare(u, c));
      case 'ssh.command':
        return s.facets.commands.some((m) => compare(m, c));
      case 'source.ip':
        return compare(s.summary.source_ip ?? '', c);
      case 'destination.port':
        return compare(String(s.summary.destination_port ?? ''), c);
      default:
        return false;
    }
  });
}

/**
 * A rule's `when` evaluated over sessions, when it is a flat object of `field: value` pairs on
 * the session fields below; anything else is evaluated approximately (no match).
 */
export function ruleMatcher(when: unknown): {
  approximate: boolean;
  test: (s: MockSession) => boolean;
} {
  if (typeof when !== 'object' || when === null || Array.isArray(when))
    return { approximate: true, test: () => false };
  const pairs = Object.entries(when as Record<string, unknown>);
  const value = (s: MockSession, field: string): readonly string[] | null => {
    switch (field) {
      case 'decoy.exposure':
        return [s.exposure];
      case 'severity':
        return s.summary.severity ? [s.summary.severity] : [];
      case 'vuln':
        return s.summary.vulns ?? [];
      case 'source_class':
        return s.summary.source_class ? [s.summary.source_class] : [];
      case 'protocol':
        return s.summary.protocol ? [s.summary.protocol] : [];
      case 'stage':
        return s.summary.max_stage ? [s.summary.max_stage] : [];
      default:
        return null;
    }
  };
  let approximate = false;
  const test = (s: MockSession) =>
    pairs.every(([field, expected]) => {
      const got = value(s, field);
      if (got === null) {
        approximate = true;
        return false;
      }
      const wanted = Array.isArray(expected) ? expected.map(String) : [String(expected)];
      return wanted.includes('*') ? got.length > 0 : got.some((g) => wanted.includes(g));
    });
  const known = pairs.every(([f]) =>
    ['decoy.exposure', 'severity', 'vuln', 'source_class', 'protocol', 'stage'].includes(f),
  );
  return { approximate: approximate || !known, test };
}
