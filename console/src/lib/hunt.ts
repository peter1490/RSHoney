/**
 * SIEM hunt queries (docs/05 W2, W3, W6): the same sources, accounts, destinations or files as a
 * decoy saw, searched in the organisation's own logs over a time window. The console has no SIEM
 * connector to run them: the API writes the hunt of one session, artifact or directory match
 * (`buildHuntQuery`, `ApiHuntButton`), and this writes it in the console for what the API does
 * not cover (several loaded directory matches at once), for the analyst to paste, over Elastic
 * Common Schema field names (the platform's own event schema), in KQL and Lucene syntax, plus
 * the bare values for a lookup list.
 *
 * Every value is attacker-controlled text (user names, URLs): it is quoted and escaped for each
 * syntax, control characters are removed, and the number and length of values are bounded, so a
 * value can never change the structure of the query.
 */

/** What to look for. Empty lists are left out of the query. */
export interface HuntSpec {
  /** Human title (what the hunt is about), shown beside the queries. */
  title: string;
  /** Addresses that connected to the decoys: matched as `source.ip`. */
  sources?: readonly string[];
  /** Account names tried or used: matched as `user.name`. */
  accounts?: readonly string[];
  /** Addresses contacted (command and control, payload hosts): `destination.ip`. */
  destinationAddresses?: readonly string[];
  /** Domains contacted: `destination.domain` or `url.domain`. */
  destinationDomains?: readonly string[];
  /** URLs fetched: `url.original`. */
  urls?: readonly string[];
  /** File digests: `file.hash.*` and `process.hash.*`. */
  hashes?: readonly string[];
  /** Window, inclusive start and exclusive end, in milliseconds since the epoch. */
  from: number;
  to: number;
}

export interface HuntQueries {
  kql: string;
  lucene: string;
  /** `kind,value` lines, one value per line (for a SIEM lookup or watch list). */
  values: string;
  /** Values left out because a list was over `MAX_HUNT_VALUES` or a value over its length. */
  omitted: number;
  /** Number of values in the query. */
  count: number;
}

/** Most values of one kind put in a query. */
export const MAX_HUNT_VALUES = 200;
/** Longest value put in a query. */
export const MAX_HUNT_VALUE_LENGTH = 512;

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;

function clean(values: readonly string[] | undefined): { kept: string[]; omitted: number } {
  const seen = new Set<string>();
  let omitted = 0;
  for (const raw of values ?? []) {
    const v = raw.replace(CONTROL, '').trim();
    if (v.length === 0) continue;
    if (v.length > MAX_HUNT_VALUE_LENGTH) {
      omitted += 1;
      continue;
    }
    if (seen.has(v)) continue;
    if (seen.size >= MAX_HUNT_VALUES) {
      omitted += 1;
      continue;
    }
    seen.add(v);
  }
  return { kept: [...seen], omitted };
}

/** A KQL or Lucene phrase: double quotes, backslash and quote escaped. */
export function quotePhrase(value: string): string {
  return `"${value.replace(CONTROL, '').replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function iso(ms: number): string {
  return Number.isFinite(ms) ? new Date(ms).toISOString() : new Date(0).toISOString();
}

interface Clause {
  fields: readonly string[];
  values: string[];
}

function kqlClause(c: Clause): string {
  const any = c.values.map(quotePhrase).join(' or ');
  const parts = c.fields.map((f) => `${f}:(${any})`);
  return parts.length === 1 ? (parts[0] ?? '') : `(${parts.join(' or ')})`;
}

function luceneClause(c: Clause): string {
  const any = c.values.map(quotePhrase).join(' OR ');
  const parts = c.fields.map((f) => `${f}:(${any})`);
  return parts.length === 1 ? (parts[0] ?? '') : `(${parts.join(' OR ')})`;
}

/**
 * Builds the hunt. Indicators of what the attacker is (sources, accounts) are ANDed, as W2 asks
 * ("the same sources and the same accounts"); indicators of where it reaches (destinations,
 * URLs, files) are ORed with each other, as W6 asks ("prior contact with those addresses").
 */
export function buildHunt(spec: HuntSpec): HuntQueries {
  const from = Math.min(spec.from, spec.to);
  const to = Math.max(spec.from, spec.to);
  const lists = {
    sources: clean(spec.sources),
    accounts: clean(spec.accounts),
    destinationAddresses: clean(spec.destinationAddresses),
    destinationDomains: clean(spec.destinationDomains),
    urls: clean(spec.urls),
    hashes: clean(spec.hashes),
  };
  const who: Clause[] = [];
  if (lists.sources.kept.length) who.push({ fields: ['source.ip'], values: lists.sources.kept });
  if (lists.accounts.kept.length) who.push({ fields: ['user.name'], values: lists.accounts.kept });
  const where: Clause[] = [];
  if (lists.destinationAddresses.kept.length)
    where.push({ fields: ['destination.ip'], values: lists.destinationAddresses.kept });
  if (lists.destinationDomains.kept.length)
    where.push({
      fields: ['destination.domain', 'url.domain', 'dns.question.name'],
      values: lists.destinationDomains.kept,
    });
  if (lists.urls.kept.length) where.push({ fields: ['url.original'], values: lists.urls.kept });
  if (lists.hashes.kept.length)
    where.push({
      fields: ['file.hash.sha256', 'file.hash.sha1', 'file.hash.md5', 'process.hash.sha256'],
      values: lists.hashes.kept,
    });

  const window = { from: iso(from), to: iso(to) };
  const build = (clause: (c: Clause) => string, and: string, or: string, time: string): string => {
    const parts: string[] = [];
    if (who.length) parts.push(who.map(clause).join(` ${and} `));
    if (where.length) {
      const any = where.map(clause).join(` ${or} `);
      parts.push(where.length > 1 ? `(${any})` : any);
    }
    parts.push(time);
    return parts.join(` ${and} `);
  };
  const kql = build(
    kqlClause,
    'and',
    'or',
    `@timestamp >= ${quotePhrase(window.from)} and @timestamp < ${quotePhrase(window.to)}`,
  );
  const lucene = build(luceneClause, 'AND', 'OR', `@timestamp:[${window.from} TO ${window.to}}`);

  const rows: string[] = ['kind,value'];
  const csv = (v: string) => (/[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
  // A leading formula character is neutralised, as the table exports do.
  const cell = (v: string) => csv(/^[=+\-@\t\r]/.test(v) ? `'${v}` : v);
  const add = (kind: string, values: string[]) => {
    for (const v of values) rows.push(`${kind},${cell(v)}`);
  };
  add('source_ip', lists.sources.kept);
  add('user_name', lists.accounts.kept);
  add('destination_ip', lists.destinationAddresses.kept);
  add('domain', lists.destinationDomains.kept);
  add('url', lists.urls.kept);
  add('file_hash', lists.hashes.kept);

  // Neither syntax has comments: the title and window are shown beside the query, not in it.
  const all = Object.values(lists);
  return {
    kql,
    lucene,
    values: rows.join('\n'),
    omitted: all.reduce((n, l) => n + l.omitted, 0),
    count: all.reduce((n, l) => n + l.kept.length, 0),
  };
}
