/**
 * The world rules as the mock applies them, mirroring crates/rsh-api/src/modules/world/check.rs
 * with the API's default policy (RFC 2606/6761 reserved suffixes, no registered fictional
 * domain, empty deny lists): every domain must be fictional, public ranges must not be private
 * (documentation ranges are a warning), the private supernet must be private. Domain-shaped
 * tokens in free text are checked as domains. Used by the mock only; the API decides.
 */

import type * as S from '@/api/schemas';

const RESERVED = [
  'example',
  'example.com',
  'example.net',
  'example.org',
  'test',
  'invalid',
  'localhost',
];
const MAX_FINDINGS = 500;

/** A domain in canonical form, or null when malformed. */
export function normalizeDomain(d: string): string | null {
  const v = d.trim().replace(/\.+$/, '').toLowerCase();
  if (v === '' || v.length > 253) return null;
  const ok = v
    .split('.')
    .every(
      (l) =>
        l !== '' &&
        l.length <= 63 &&
        !l.startsWith('-') &&
        !l.endsWith('-') &&
        /^[a-z0-9-]+$/.test(l),
    );
  return ok ? v : null;
}

export function under(domain: string, suffix: string): boolean {
  const s = suffix.replace(/^\.+/, '');
  return domain === s || (domain.endsWith(s) && domain.slice(0, -s.length).endsWith('.'));
}

type Net = [number, number];

function parseCidr(s: string): Net | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(s.trim());
  if (!m) return null;
  const parts = m.slice(1, 5).map(Number);
  const len = Number(m[5]);
  if (parts.some((p) => p > 255) || len > 32) return null;
  const ip = parts.reduce((acc, p) => acc * 256 + p, 0);
  return [ip, len];
}

function inside([ip, len]: Net, [outer, outerLen]: Net): boolean {
  if (len < outerLen) return false;
  const size = 2 ** (32 - outerLen);
  return Math.floor(ip / size) === Math.floor(outer / size);
}

const PRIVATE: Net[] = [
  [10 * 2 ** 24, 8],
  [(172 * 256 + 16) * 2 ** 16, 12],
  [(192 * 256 + 168) * 2 ** 16, 16],
];
const DOCUMENTATION: Net[] = [
  [((192 * 256 + 0) * 256 + 2) * 256, 24],
  [((198 * 256 + 51) * 256 + 100) * 256, 24],
  [((203 * 256 + 0) * 256 + 113) * 256, 24],
];

/** A persona as the rules see it (what it shows an attacker). */
export interface PersonaFacts {
  id: string;
  organisation: string | null;
  fqdn: string | null;
  dnsDomain: string | null;
  forest: string | null;
  hostname: string;
  accounts: { display_name?: string | null; username: string; email?: string | null }[];
  certificates: { subject_cn: string; subject_alt_names: string[]; issuer_cn?: string | null }[];
}

export class Rules {
  readonly findings: S.WorldFinding[] = [];
  truncated = false;

  push(rule: string, severity: S.WorldSeverity, path: string, message: string): void {
    if (this.findings.length >= MAX_FINDINGS) {
      this.truncated = true;
      return;
    }
    if (this.findings.some((f) => f.rule === rule && f.path === path)) return;
    this.findings.push({ rule, severity, path, message: message.slice(0, 300) });
  }

  private domainValue(path: string, d: string): void {
    if (!d.includes('.')) return;
    if (!RESERVED.some((s) => under(d, s)))
      this.push(
        'non_fictional_domain',
        'error',
        path,
        `\`${d}\` is neither under a reserved name nor a domain registered for deception`,
      );
  }

  domain(path: string, value: string): void {
    const d = normalizeDomain(value);
    if (d === null) this.push('invalid_domain', 'error', path, 'not a domain name');
    else this.domainValue(path, d);
  }

  text(path: string, value: string): void {
    if (!value) return;
    for (const token of value.split(/[\s,;<>()"']/)) {
      const t = token.split('@').at(-1) ?? token;
      if (!t.includes('.') || /^[\d.]+$/.test(t) || t.includes(':')) continue;
      const d = normalizeDomain(t);
      const tld = d?.split('.').at(-1) ?? '';
      if (d && d.includes('.') && tld.length >= 2 && /^[a-z]+$/.test(tld))
        this.domainValue(path, d);
    }
  }

  world(w: S.WorldDefinition): void {
    this.text('organisation_name', w.organisation_name);
    this.text('slug', w.slug.replace(/-/g, ' '));
    if (w.notes) this.text('notes', w.notes);
    if (w.public_ca) this.text('public_ca', w.public_ca);
    const seen = new Set<string>();
    for (const [list, items] of [
      ['domains', w.domains ?? []],
      ['external_domains', w.external_domains ?? []],
    ] as const) {
      items.forEach((d, i) => {
        const path = `${list}.${i}`;
        this.domain(path, d);
        const n = normalizeDomain(d);
        if (n !== null) {
          if (seen.has(n)) this.push('duplicate_name', 'warning', path, `\`${n}\` is listed twice`);
          seen.add(n);
        }
      });
    }
    (w.products ?? []).forEach((p, i) => this.text(`products.${i}.product`, p.product));
    (w.public_ranges ?? []).forEach((r, i) => {
      const path = `public_ranges.${i}`;
      const net = parseCidr(r);
      if (!net) this.push('invalid_range', 'error', path, 'not an IPv4 network `a.b.c.d/n`');
      else if (PRIVATE.some((p) => inside(net, p)))
        this.push(
          'reserved_range',
          'error',
          path,
          `${r} is private address space, not a public range`,
        );
      else if (DOCUMENTATION.some((p) => inside(net, p)))
        this.push(
          'documentation_range',
          'warning',
          path,
          `${r} is a documentation range (RFC 5737): fine for a lab, visible to an attacker`,
        );
    });
    if (w.private_supernet) {
      const net = parseCidr(w.private_supernet);
      if (!net || !PRIVATE.some((p) => inside(net, p)))
        this.push(
          'private_supernet',
          'error',
          'private_supernet',
          `${w.private_supernet} is not inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16`,
        );
    }
  }

  persona(p: PersonaFacts): void {
    const at = (s: string) => `personas[${p.id}].${s}`;
    if (p.organisation) this.text(at('world.organisation'), p.organisation);
    if (p.fqdn) this.domain(at('host.fqdn'), p.fqdn);
    if (p.dnsDomain) this.domain(at('host.dns_domain'), p.dnsDomain);
    if (p.forest) this.domain(at('host.forest'), p.forest);
    this.text(at('host.hostname'), p.hostname);
    p.accounts.forEach((a, i) => {
      if (a.display_name) this.text(at(`accounts.${i}.display_name`), a.display_name);
      this.text(at(`accounts.${i}.username`), a.username.replace(/[._]/g, ' '));
      if (a.email) {
        const k = a.email.lastIndexOf('@');
        if (k < 0)
          this.push('invalid_email', 'warning', at(`accounts.${i}.email`), 'not an address');
        else this.domain(at(`accounts.${i}.email`), a.email.slice(k + 1));
      }
    });
    p.certificates.forEach((c, i) => {
      [c.subject_cn, ...c.subject_alt_names].forEach((n, j) => {
        const path = at(`certificates.${i}.names.${j}`);
        const v = n.trim().replace(/^\*\./, '');
        if (v.includes('.') && !/^[\d.]+$/.test(v)) this.domain(path, v);
        else this.text(path, v);
      });
      if (c.issuer_cn) this.text(at(`certificates.${i}.issuer_cn`), c.issuer_cn);
    });
  }

  sorted(): S.WorldFinding[] {
    const rank = { error: 0, warning: 1, info: 2 } as const;
    return [...this.findings].sort((a, b) => rank[a.severity] - rank[b.severity]);
  }
}

/** Structural problems (`validation_failed`), as `WorldDefinition::problems` reports them. */
export function problems(w: S.WorldDefinition): S.FieldProblem[] {
  const out: S.FieldProblem[] = [];
  const bad = (field: string, message: string) => out.push({ location: 'body', field, message });
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(w.slug))
    bad('slug', '1–64 of `a-z`, `0-9`, `-`, not starting with `-`');
  const n = [...w.organisation_name.trim()].length;
  if (n === 0 || n > 200) bad('organisation_name', '1–200 characters');
  if (!/^[a-z0-9_.-]{1,64}$/.test(w.sector))
    bad('sector', 'a sector pack key: 1–64 of `a-z`, `0-9`, `-`, `_`, `.`');
  if (!/^[a-z]{2}$/.test(w.country)) bad('country', 'two lower-case letters');
  if (w.language && !/^[a-z]{2}$/.test(w.language)) bad('language', 'two lower-case letters');
  if (!(w.people >= 1 && w.people <= 1_000_000)) bad('people', '1 to 1 000 000');
  if (!(w.sites >= 1 && w.sites <= 10_000)) bad('sites', '1 to 10 000');
  const year = new Date(w.reference_time).getUTCFullYear();
  if (!(year >= 2000 && year <= 2200)) bad('reference_time', 'between the years 2000 and 2200');
  for (const [list, items, max] of [
    ['domains', w.domains ?? [], 64],
    ['external_domains', w.external_domains ?? [], 256],
    ['public_ranges', w.public_ranges ?? [], 64],
  ] as const) {
    if (items.length > max) bad(list, 'too many entries');
    items.slice(0, max).forEach((d, i) => {
      if (d === '' || d.length > 253) bad(`${list}.${i}`, '1–253 characters');
    });
  }
  if ((w.products ?? []).length > 256) bad('products', 'at most 256 products');
  (w.products ?? []).slice(0, 256).forEach((p, i) => {
    if (p.product === '' || p.product.length > 128)
      bad(`products.${i}.product`, '1–128 characters');
    if (!(p.count >= 1 && p.count <= 100_000)) bad(`products.${i}.count`, '1 to 100 000');
  });
  return out.slice(0, 100);
}
