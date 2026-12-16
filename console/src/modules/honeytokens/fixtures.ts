/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Illustrative state of the honeytokens mock: one token per trip of the shared world
 * (`ctx.world.tokenTrips`, so the overview's trip count and this list agree), each planted on
 * the decoy where it was taken, plus tokens that never tripped. Some trips are production
 * sightings reported by the SIEM. Values follow the API's development minter (`DevMinter`:
 * `example.test` names, `dev-` prefixes); they are kept here only so the mock can answer the
 * creation and the audited reveal. Production systems use `.example` names. Time comes from
 * `ctx.now`; everything else from the seed.
 */

import { etagFor, fakeSha256, iso, typedId, type MockContext } from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import type { MockDecoy, MockSession } from '@/api/mock/world';
import type * as S from '@/api/schemas';
import type { Rng } from '@/lib/random';
import { TOKEN_KINDS } from './catalog';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const ALPHABET = '0123456789abcdefghjkmnpqrstvwxyz';
const LEAD = 'dev-deception-lead';

export type TokenKind = S.HoneytokenKind;

/** Family of the values each kind mints (the development minter's mapping). */
export const CLASS_OF: Record<TokenKind, S.TokenClass> = {
  credential: 'password',
  api_key: 'api_key',
  url: 'canary_url',
  dns_name: 'canary_dns',
  document: 'custom',
  config_secret: 'connection_string',
  session_cookie: 'session_id',
};

/** Descriptor id of the development minter for a kind (`dev-<kind>`). */
export function descriptorOf(kind: TokenKind): string {
  return `dev-${kind.replace(/_/g, '-')}`;
}

const NAMES: Record<TokenKind, string> = {
  credential: 'Backup operator password',
  api_key: 'Deployment API key',
  url: 'Canary link in the wiki export',
  dns_name: 'Internal DNS canary',
  document: 'Board minutes draft',
  config_secret: 'Reporting database connection string',
  session_cookie: 'Admin console session cookie',
};

const LOCATIONS: Record<TokenKind, string> = {
  credential: '/home/backup/.netrc',
  api_key: '/opt/deploy/.env',
  url: '/var/www/wiki/export/README.html',
  dns_name: '/etc/hosts.allow (comment)',
  document: '\\\\files\\board\\minutes-draft.docx',
  config_secret: '/etc/reporting/app.ini',
  session_cookie: 'Set-Cookie on /admin/login',
};

const CAMPAIGNS = ['spring-refresh', 'vpn-lures', 'wiki-seeding'];

/** Production systems a SIEM reports sightings on (documentation names only). */
const PRODUCTION = [
  'vpn-gw-01.corp.example',
  'erp-app-02.corp.example',
  'git.corp.example',
  'mail-01.corp.example',
];

export interface TokenRecord {
  view: Omit<S.HoneytokenView, 'etag'>;
  /** Kept only to answer the creation and the audited reveal. */
  value: string;
  placements: S.Placement[];
}

export interface HoneytokensState {
  tokens: Map<string, TokenRecord>;
  trips: S.TokenTrip[];
}

function random(rng: Rng, n: number): string {
  let out = '';
  for (let i = 0; i < n; i++) out += ALPHABET[rng.int(0, ALPHABET.length - 1)] ?? '0';
  return out;
}

/** A value in the development minter's formats. */
export function mintValue(rng: Rng, kind: TokenKind): { value: string; username: string | null } {
  const r = random(rng, 26);
  switch (kind) {
    case 'credential':
      return { value: `Dev-${random(rng, 16)}`, username: `dev.honey.${random(rng, 6)}` };
    case 'api_key':
      return { value: `devkey_${r}`, username: null };
    case 'url':
      return { value: `https://canary.example.test/t/${r}`, username: null };
    case 'dns_name':
      return { value: `${r}.canary.example.test`, username: null };
    case 'document':
      return { value: `dev-doc-${r}`, username: null };
    case 'config_secret':
      return { value: `dev-secret-${r}`, username: null };
    case 'session_cookie':
      return { value: `devsess${r}`, username: null };
  }
}

export function tokenEtag(id: string, revision: number): string {
  return etagFor(`honeytoken:${id}`, revision);
}

export function tokenView(rec: TokenRecord): S.HoneytokenView {
  return { ...rec.view, etag: tokenEtag(rec.view.id, rec.view.revision) };
}

/** A token record as the API stores it after minting. */
export function newRecord(args: {
  id: string;
  kind: TokenKind;
  name: string;
  description?: string | null;
  campaign?: string | null;
  tags?: string[];
  expiresAt?: number | null;
  createdAt: number;
  createdBy: string;
  minted: { value: string; username: string | null };
  minterPlacement: number;
  placements: Omit<S.Placement, 'token_id'>[];
  state?: S.TokenState;
}): TokenRecord {
  const descriptor = descriptorOf(args.kind);
  const digest = fakeSha256(`${descriptor}\0${args.minted.value}`);
  const placements = args.placements.map((p) => ({ ...p, token_id: args.id }));
  const decoys = [...new Set(placements.flatMap((p) => (p.decoy_id ? [p.decoy_id] : [])))].sort();
  return {
    value: args.minted.value,
    placements,
    view: {
      id: args.id,
      name: args.name,
      description: args.description ?? null,
      campaign: args.campaign ?? null,
      tags: args.tags ?? [],
      kind: args.kind,
      class: CLASS_OF[args.kind],
      descriptor,
      decoys,
      expires_at: args.expiresAt ? iso(args.expiresAt) : null,
      key_id: 1,
      minter_placement: args.minterPlacement,
      registry_id: `tkn-${digest.slice(0, 24)}`,
      revision: 1,
      state: args.state ?? 'active',
      created_at: iso(args.createdAt),
      created_by: args.createdBy,
      updated_at: iso(args.createdAt),
      updated_by: args.createdBy,
      username: args.minted.username,
      value_hash: fakeSha256(`value-hash:${args.minted.value}`),
      value_length: args.minted.value.length,
    },
  };
}

function sessionOn(sessions: readonly MockSession[], decoy: MockDecoy, rng: Rng) {
  const on = sessions.filter((s) => s.summary.decoy_id === decoy.id && !s.hostile);
  return on.length > 0 ? on[rng.int(0, on.length - 1)] : undefined;
}

function build(ctx: MockContext): HoneytokensState {
  const { world, now } = ctx;
  const root = ctx.rng('honeytokens');
  const tokens = new Map<string, TokenRecord>();
  const trips: S.TokenTrip[] = [];
  let minter = 1;

  world.tokenTrips.forEach((t, i) => {
    const r = root.fork(`trip${i}`);
    // Kind and alert of the trip's honeytoken come from the world (shared with the credentials
    // and alerting mocks).
    const kind = t.kind;
    const decoy = world.decoy(t.decoyId);
    const hostile = i === 3;
    const createdAt = Math.max(t.at - r.int(2, 40) * DAY, now - 90 * DAY);
    const planted: Omit<S.Placement, 'token_id'> = {
      id: typedId(r, 'plc'),
      decoy_id: decoy?.id ?? null,
      location: hostile ? HOSTILE.traversal : LOCATIONS[kind],
      method: 'planted',
      planted_at: iso(createdAt),
      session_id: null,
      source_ip: null,
    };
    const placements = [planted];
    // A third of the tokens were also handed to a session that took them.
    const taker = decoy && i % 3 === 0 ? sessionOn(world.sessions, decoy, r) : undefined;
    let emitted: Omit<S.Placement, 'token_id'> | null = null;
    if (taker) {
      emitted = {
        id: typedId(r, 'plc'),
        decoy_id: decoy?.id ?? null,
        location: `${LOCATIONS[kind]} (served to a session)`,
        method: 'emitted',
        planted_at: iso(Math.min(taker.startedMs, t.at - HOUR)),
        session_id: taker.summary.id,
        source_ip: taker.summary.source_ip ?? null,
      };
      placements.push(emitted);
    }
    const rec = newRecord({
      id: t.tokenId,
      kind,
      name: hostile ? HOSTILE.markup : `${NAMES[kind]} — ${decoy?.host ?? 'unplaced'}`,
      description: hostile
        ? `Planted by ${HOSTILE.template}`
        : `Illustrative ${kind.replace(/_/g, ' ')} planted on ${decoy?.host ?? 'a decoy'}.`,
      campaign: hostile ? HOSTILE.formula : (CAMPAIGNS[i % CAMPAIGNS.length] ?? null),
      tags: i % 4 === 0 ? ['lure', 'tier-1'] : ['lure'],
      expiresAt: i % 8 === 0 ? createdAt + 180 * DAY : null,
      createdAt,
      createdBy: LEAD,
      minted: mintValue(r, kind),
      minterPlacement: minter++,
      placements,
      state: i % 17 === 16 ? 'retired' : 'active',
    });
    tokens.set(rec.view.id, rec);

    const production = i % 6 === 5;
    const source = emitted?.source_ip ?? t.sourceIp;
    trips.push({
      id: t.id,
      token_id: t.tokenId,
      kind,
      at: iso(t.at),
      observed_on: production ? 'production' : 'decoy',
      observed_system: production
        ? (PRODUCTION[i % PRODUCTION.length] ?? 'vpn-gw-01.corp.example')
        : t.decoyId,
      trip_source: production
        ? 'siem'
        : kind === 'url' || kind === 'dns_name'
          ? 'canary'
          : kind === 'credential'
            ? 'credential'
            : 'decoy',
      method: production ? 'siem_match' : i % 4 === 1 ? 'active_set' : 'mac',
      key_standing: production
        ? null
        : i % 10 === 7
          ? 'expired'
          : i % 23 === 11
            ? 'revoked'
            : 'current',
      placement_id: (emitted ?? planted).id,
      session_id: production ? null : (taker?.summary.id ?? null),
      decoy_id: production ? null : t.decoyId,
      source_ip: source,
      transformations: i % 5 === 2 ? ['base64'] : [],
      context: hostile
        ? `User-Agent: ${HOSTILE.crlf} [token]`
        : production
          ? 'auth failure for [token] (SIEM excerpt, illustrative)'
          : 'Authorization: Bearer [token]',
      alert_id: t.alertId,
      field: null,
    });
  });

  // Tokens that never tripped.
  const decoys = world.decoys;
  for (let i = 0; i < 20; i++) {
    const r = root.fork(`quiet${i}`);
    const kind = TOKEN_KINDS[(i * 3) % TOKEN_KINDS.length] ?? 'api_key';
    const decoy = decoys.length > 0 ? decoys[r.int(0, decoys.length - 1)] : undefined;
    const createdAt = now - r.int(1, 60) * DAY - r.int(0, 23) * HOUR;
    const rec = newRecord({
      id: typedId(r, 'tok'),
      kind,
      name: `${NAMES[kind]} — ${decoy?.host ?? 'unplaced'}`,
      description: null,
      campaign: CAMPAIGNS[i % CAMPAIGNS.length] ?? null,
      tags: [],
      expiresAt: null,
      createdAt,
      createdBy: LEAD,
      minted: mintValue(r, kind),
      minterPlacement: minter++,
      placements: decoy
        ? [
            {
              id: typedId(r, 'plc'),
              decoy_id: decoy.id,
              location: LOCATIONS[kind],
              method: 'planted',
              planted_at: iso(createdAt),
              session_id: null,
              source_ip: null,
            },
          ]
        : [],
      state: i % 5 === 4 ? 'retired' : 'active',
    });
    tokens.set(rec.view.id, rec);
  }
  return { tokens, trips };
}

const STATES = new WeakMap<MockContext, HoneytokensState>();

/** The honeytokens mock state of one transport (shared by every handler of that transport). */
export function honeytokensState(ctx: MockContext): HoneytokensState {
  let s = STATES.get(ctx);
  if (!s) {
    s = build(ctx);
    STATES.set(ctx, s);
  }
  return s;
}

/** The path graph of a token, built as the API builds it (token → placements → trips). */
export function graphOf(rec: TokenRecord, trips: readonly S.TokenTrip[]): S.TokenGraph {
  const nodes = new Map<string, S.GraphNode>();
  const edges: S.GraphEdge[] = [];
  const node = (id: string, kind: S.GraphNodeKind, label: string, at?: string | null) => {
    if (!nodes.has(id)) nodes.set(id, { id, kind, label, at: at ?? null });
    return id;
  };
  const edge = (from: string, to: string, relation: S.GraphRelation, at?: string | null) =>
    edges.push({ from, to, relation, at: at ?? null });
  const token = node(`token:${rec.view.id}`, 'token', rec.view.name, rec.view.created_at);
  const byPlacement = new Map<string, string>();
  for (const p of rec.placements) {
    const pn = node(`placement:${p.id}`, 'placement', p.location, p.planted_at);
    byPlacement.set(p.id, pn);
    edge(token, pn, 'planted_in', p.planted_at);
    if (p.decoy_id) edge(pn, node(`decoy:${p.decoy_id}`, 'decoy', p.decoy_id), 'planted_on');
    if (p.session_id) {
      const sn = node(`session:${p.session_id}`, 'session', p.session_id);
      edge(pn, sn, 'taken_by', p.planted_at);
      if (p.source_ip) edge(sn, node(`source:${p.source_ip}`, 'source', p.source_ip), 'from');
    }
  }
  const mine = trips
    .filter((t) => t.token_id === rec.view.id)
    .sort((a, b) => a.at.localeCompare(b.at));
  for (const t of mine) {
    const tn = node(`trip:${t.id}`, 'trip', `${t.observed_on} ${t.observed_system}`, t.at);
    const origin = (t.placement_id && byPlacement.get(t.placement_id)) || token;
    edge(origin, tn, 'tripped', t.at);
    const sys = node(`system:${t.observed_on}:${t.observed_system}`, 'system', t.observed_system);
    edge(tn, sys, 'used_on', t.at);
    if (t.source_ip)
      edge(node(`source:${t.source_ip}`, 'source', t.source_ip), tn, 'used_by', t.at);
    if (t.session_id)
      edge(tn, node(`session:${t.session_id}`, 'session', t.session_id), 'seen_in', t.at);
  }
  return { token_id: rec.view.id, nodes: [...nodes.values()], edges, truncated: false };
}
