/**
 * UNVERIFIED — not captured from a reference system.
 *
 * The mock's copy of the publication guard rails (crates/rsh-api/src/modules/sharing/guard.rs,
 * docs/06 §9), simplified: canonical values, protected values, the allow-list, kinds, evidence,
 * source classes, confidence, times, expiry, network breadth, evidence strength on blocking feeds
 * and the cap. Used by `mock.ts` only; the console never decides publication itself.
 *
 * One deliberate difference: the API protects the documentation ranges (RFC 5737, RFC 3849), but
 * the mock may only use those ranges, so here they behave as public addresses. Decoy addresses
 * are protected, as in the API.
 */

import type * as S from '@/api/schemas';

const STAGES: readonly S.ExploitStage[] = [
  'check',
  'trigger',
  'payload_delivery',
  'execution',
  'interactive',
];

export function parseV4(s: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  let n = 0;
  for (let i = 1; i <= 4; i++) {
    const part = Number(m[i]);
    if (part > 255 || ((m[i]?.length ?? 0) > 1 && m[i]?.startsWith('0'))) return null;
    n = n * 256 + part;
  }
  return n;
}

function v4ToString(n: number): string {
  return [24, 16, 8, 0].map((sh) => Math.floor(n / 2 ** sh) % 256).join('.');
}

export interface V4Net {
  base: number;
  prefix: number;
}

export function parseV4Net(s: string): V4Net | null {
  const [addr = '', len] = s.split('/', 2);
  const base = parseV4(addr);
  if (base === null) return null;
  const prefix = len === undefined ? 32 : Number(len);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32 || (len ?? '').length > 2) return null;
  const size = 2 ** (32 - prefix);
  return { base: Math.floor(base / size) * size, prefix };
}

function netContains(net: V4Net, addr: number): boolean {
  const size = 2 ** (32 - net.prefix);
  return addr >= net.base && addr < net.base + size;
}

function netsOverlap(a: V4Net, b: V4Net): boolean {
  return netContains(a, b.base) || netContains(b, a.base);
}

const V6 = /^[0-9a-f:]+$/i;

function isV6(s: string): boolean {
  return s.includes(':') && V6.test(s) && s.length <= 39 && (s.match(/::/g) ?? []).length <= 1;
}

/** Non-public IPv4 ranges the API never publishes (documentation ranges excepted, see above). */
const PROTECTED_V4: readonly V4Net[] = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '224.0.0.0/4',
  '240.0.0.0/4',
].flatMap((n) => {
  const p = parseV4Net(n);
  return p ? [p] : [];
});

const PROTECTED_SUFFIXES = ['localhost', 'local', 'internal', 'invalid', 'home.arpa'];

const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;

const HASH_LENGTH: Record<S.HashAlgorithm, number> = { md5: 32, sha1: 40, sha256: 64, sha512: 128 };

export interface Canonical {
  kind: S.IndicatorKind;
  value: string;
  key: string;
  algorithm: S.HashAlgorithm | null;
  method: string | null;
  /** IPv4 host of an address, network or URL, when there is one. */
  net: V4Net | null;
  /** Host name of a domain or URL. */
  host: string | null;
}

/** Canonical form of an indicator, or the reason it is malformed. */
export function canonical(i: S.Indicator): Canonical | string {
  const raw = i.value.trim();
  if (raw.length === 0 || raw.length > 2048)
    return 'The value is empty or longer than 2048 characters.';
  const base = { algorithm: null, method: null, net: null, host: null };
  switch (i.kind) {
    case 'address': {
      const n = parseV4(raw);
      if (n !== null) {
        const v = v4ToString(n);
        return {
          ...base,
          kind: 'address',
          value: v,
          key: `address:${v}`,
          net: { base: n, prefix: 32 },
        };
      }
      if (isV6(raw)) {
        const v = raw.toLowerCase();
        return { ...base, kind: 'address', value: v, key: `address:${v}` };
      }
      return 'Not an IPv4 or IPv6 address.';
    }
    case 'network': {
      const net = parseV4Net(raw);
      if (!net || !raw.includes('/')) return 'Not a network in CIDR notation.';
      const v = `${v4ToString(net.base)}/${net.prefix}`;
      return { ...base, kind: 'network', value: v, key: `network:${v}`, net };
    }
    case 'url': {
      const m = /^(https?):\/\/([^/?#\s]+)([^\s]*)$/i.exec(raw);
      if (!m) return 'Not an http or https URL.';
      const host = (m[2] ?? '').toLowerCase();
      const v = `${(m[1] ?? '').toLowerCase()}://${host}${m[3] ?? ''}`;
      const n = parseV4(host.replace(/:\d+$/, ''));
      return {
        ...base,
        kind: 'url',
        value: v,
        key: `url:${v}`,
        host: host.replace(/:\d+$/, ''),
        net: n === null ? null : { base: n, prefix: 32 },
      };
    }
    case 'domain': {
      const v = raw.toLowerCase().replace(/\.$/, '');
      if (!DOMAIN.test(v)) return 'Not a domain name.';
      return { ...base, kind: 'domain', value: v, key: `domain:${v}`, host: v };
    }
    case 'file_hash': {
      const v = raw.toLowerCase();
      const algo =
        i.algorithm ??
        (Object.entries(HASH_LENGTH).find(([, n]) => n === v.length)?.[0] as
          S.HashAlgorithm | undefined);
      if (!algo || !/^[0-9a-f]+$/.test(v) || HASH_LENGTH[algo] !== v.length)
        return 'Not a hex digest of the named algorithm.';
      return {
        ...base,
        kind: 'file_hash',
        value: v,
        key: `file_hash:${algo}:${v}`,
        algorithm: algo,
      };
    }
    case 'client_fingerprint': {
      const method = (i.method ?? '').trim().toLowerCase();
      if (!/^[a-z0-9]{1,16}$/.test(method))
        return 'A client fingerprint names its method (ja3, ja4, hassh…).';
      const v = raw.toLowerCase();
      if (v.length > 512 || /\s/.test(v)) return 'Not a fingerprint value.';
      return {
        ...base,
        kind: 'client_fingerprint',
        value: v,
        key: `client_fingerprint:${method}:${v}`,
        method,
      };
    }
  }
}

function hostMatches(host: string, domain: string): boolean {
  return host === domain || host.endsWith(`.${domain}`) || domain.endsWith(`.${host}`);
}

export interface GuardContext {
  now: number;
  feed: S.FeedDetail;
  allow: readonly S.AllowView[];
  /** Addresses and host names of the platform's decoys (never published). */
  decoyAddresses: ReadonlySet<string>;
  decoyHosts: ReadonlySet<string>;
  /** Entries already in the feed, by key. */
  existing: ReadonlyMap<string, S.PublishedEntry>;
}

export type Verdict =
  | { ok: true; c: Canonical; expires: number; warnings: string[]; tags: string[] }
  | { ok: false; reason: S.RejectionCode; detail: string; key: string | null };

const refuse = (reason: S.RejectionCode, detail: string, key: string | null = null): Verdict => ({
  ok: false,
  reason,
  detail,
  key,
});

/** Excluded from blocking feeds: scanners and our own tools are never blocked. */
const BLOCKING_EXCLUDED: readonly S.FeedSourceClass[] = ['research_scanner', 'own_tooling'];
const SESSION = /^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const TAG = /^[A-Za-z0-9_.:/=-]{1,64}$/;

/** The guard rails for one candidate, in the API's order. */
export function judge(candidate: S.Candidate, g: GuardContext): Verdict {
  const c = canonical(candidate.indicator);
  if (typeof c === 'string') return refuse('invalid_value', c);
  const key = c.key;
  if (c.net && PROTECTED_V4.some((p) => netsOverlap(p, c.net as V4Net)))
    return refuse('protected', 'The value touches a protected range.', key);
  if (c.kind === 'address' && g.decoyAddresses.has(c.value))
    return refuse('protected', 'The value is an address of the platform.', key);
  if (
    c.host &&
    (PROTECTED_SUFFIXES.some((s) => hostMatches(c.host as string, s)) ||
      [...g.decoyHosts].some((h) => hostMatches(c.host as string, h)))
  )
    return refuse('protected', 'The value touches a protected or internal name.', key);
  const allowed = g.allow.find((a) => {
    if (a.kind === 'network') {
      const n = parseV4Net(a.value);
      return !!(n && c.net && netsOverlap(n, c.net));
    }
    if (a.kind === 'domain') return !!c.host && hostMatches(c.host, a.value);
    if (a.kind === 'hash') return c.kind === 'file_hash' && c.value === a.value.toLowerCase();
    return c.kind === 'client_fingerprint' && c.value === a.value && c.method === a.method;
  });
  if (allowed)
    return refuse(
      'allow_listed',
      `The value matches the allow-list (${allowed.category.replace(/_/g, ' ')}: ${allowed.value}).`,
      key,
    );
  if (!g.feed.kinds.includes(c.kind))
    return refuse('kind_not_accepted', 'The feed does not carry this kind.', key);
  const evidence = candidate.evidence ?? [];
  if (evidence.length === 0) return refuse('no_justification', 'No session reference.', key);
  if (evidence.some((e) => !SESSION.test(e.session_id) || Date.parse(e.observed_at) > g.now))
    return refuse('invalid_evidence', 'A session reference is malformed or in the future.', key);
  if (g.feed.purpose === 'blocking' && BLOCKING_EXCLUDED.includes(candidate.source_class))
    return refuse('source_class_excluded', 'This source class is never blocked.', key);
  if (candidate.confidence > 100 || candidate.confidence < g.feed.min_confidence)
    return refuse(
      'below_confidence',
      `Confidence below the feed's minimum (${g.feed.min_confidence}).`,
      key,
    );
  const first = Date.parse(candidate.first_seen);
  const last = Date.parse(candidate.last_seen);
  if (!(first <= last) || last > g.now)
    return refuse('invalid_times', 'Sighting times are inconsistent or in the future.', key);
  if (!candidate.expires) return refuse('missing_expiry', 'No expiry.', key);
  let expires = Date.parse(candidate.expires);
  if (!(expires > g.now)) return refuse('expired', 'Expiry at or before now.', key);
  if (c.kind === 'network' && c.net && c.net.prefix < 24)
    return refuse('network_too_broad', 'A network broader than /24.', key);
  if (
    g.feed.purpose === 'blocking' &&
    !evidence.some((e) => e.honey_credential || (e.stage ? STAGES.indexOf(e.stage) >= 1 : false))
  )
    return refuse(
      'insufficient_evidence',
      'A blocking feed needs an exploit stage reached or a honey credential used.',
      key,
    );
  if (!g.existing.has(key) && g.existing.size >= g.feed.max_entries)
    return refuse('cap_exceeded', 'The feed is full.', key);
  const warnings: string[] = [];
  const max = g.now + g.feed.max_ttl_secs * 1000;
  if (expires > max) {
    expires = max;
    warnings.push("Expiry shortened to the feed's maximum lifetime.");
  }
  const tags = (candidate.tags ?? []).filter((t) => TAG.test(t));
  if (tags.length !== (candidate.tags ?? []).length) warnings.push('Malformed tags were dropped.');
  return { ok: true, c, expires, warnings, tags };
}
