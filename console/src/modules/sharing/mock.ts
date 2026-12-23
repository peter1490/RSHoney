/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `sharing` API module over the shared world: feeds whose entries come from the
 * world's sessions (source addresses, payload URLs, file digests, client fingerprints), the
 * guard rails of `guard.ts` on every publication, the allow-list (research scanners of the world
 * included, so pushing them is refused as the API refuses it), external feeds and disclosure
 * packages under the two-person rule (a different person decides before the request expires;
 * the default channel holds an approved package inside the organisation). Validation mirrors
 * crates/rsh-api/src/modules/sharing.
 */

import { decidePermission } from '@/api/access';
import { HOSTILE } from '@/api/mock/hostile';
import { illustrativeDocument } from '@/api/mock/objects';
import {
  checkIfMatch,
  defineMock,
  etagFor,
  fakeSha256,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockPrincipal,
} from '@/api/mock/kit';
import { whoAmIFor } from '@/api/mock/mockTransport';
import type * as S from '@/api/schemas';
import {
  ALLOW_CATALOG,
  DISCLOSURE_CATALOG,
  ENTRY_CATALOG,
  FEED_CATALOG,
  FEED_KEY_CATALOG,
} from './catalog';
import { canonical, judge } from './guard';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** Lifetime of a two-person request (the API's `approval_ttl`; illustrative value). */
export const APPROVAL_TTL_MS = 72 * HOUR;
/** Most candidates per publication request (the API's `MAX_CANDIDATES`; illustrative value). */
const MAX_CANDIDATES = 1000;
const MAX_SESSIONS_KEPT = 20;
const STAGES: readonly S.ExploitStage[] = [
  'check',
  'trigger',
  'payload_delivery',
  'execution',
  'interactive',
];

const field = (f: string, message: string): S.FieldProblem => ({
  location: 'body',
  field: f,
  message,
});

function checkText(name: string, value: string, min: number, max: number): void {
  const n = [...value.trim()].length;
  if (n < min || [...value].length > max)
    problem('validation_failed', `${name}: ${min} to ${max} characters`, {
      errors: [field(name, `${min} to ${max} characters`)],
    });
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(value))
    problem('validation_failed', `${name}: control characters are not accepted`, {
      errors: [field(name, 'control characters are not accepted')],
    });
}

function checkList(name: string, values: readonly string[], maxItems: number, maxChars: number) {
  if (values.length > maxItems)
    problem('validation_failed', `${name}: at most ${maxItems} items`, {
      errors: [field(name, `at most ${maxItems} items`)],
    });
  for (const v of values) checkText(name, v, 1, maxChars);
}

interface FeedRecord {
  feed: Omit<S.FeedDetail, 'effective_publication' | 'revision' | 'etag' | 'entry_count'>;
  revision: number;
}

interface DisclosureRecord {
  d: Omit<S.DisclosureView, 'effective_state' | 'revision' | 'etag'>;
  revision: number;
}

function effectivePublication(f: FeedRecord['feed'], now: number): S.PublicationState {
  if (
    f.publication === 'pending_approval' &&
    f.approval &&
    now >= Date.parse(f.approval.expires_at)
  )
    return 'expired';
  return f.publication;
}

function effectiveState(d: DisclosureRecord['d'], now: number): S.DisclosureState {
  if (d.state === 'pending_approval' && now >= Date.parse(d.approval.expires_at)) return 'expired';
  return d.state;
}

function sourceClassOf(s: S.SourceClass | null | undefined): S.FeedSourceClass {
  return s ?? 'unknown';
}

/** The two-person request filed now by `who` (people only; reason 1–1000). */
function request(who: MockPrincipal | null, reason: string, now: number): S.TwoPerson {
  if (!who) problem('human_required', 'whatever leaves the organisation is requested by a person');
  checkText('reason', reason, 1, 1000);
  return {
    requested_by: who.id,
    requested_at: iso(now),
    reason: reason.trim(),
    expires_at: iso(now + APPROVAL_TTL_MS),
    verdict: null,
    decided_by: null,
    decided_at: null,
    comment: null,
  };
}

/** A second person's decision on a pending request (the API's `decide_two_person`). */
function decide(
  who: MockPrincipal | null,
  req: S.TwoPerson,
  body: S.TwoPersonDecision,
  now: number,
): S.TwoPerson {
  if (!who) problem('human_required', 'the second person is a person, not an API key');
  if (who.id === req.requested_by)
    problem('self_approval_forbidden', 'the requester cannot decide their own request');
  if (req.verdict) problem('approval_not_pending', 'this request was already decided');
  if (now >= Date.parse(req.expires_at)) problem('approval_expired', 'the request has expired');
  if (body.comment) checkText('comment', body.comment, 0, 1000);
  return {
    ...req,
    verdict: body.verdict,
    decided_by: who.id,
    decided_at: iso(now),
    comment: body.comment?.trim() || null,
  };
}

function seed(ctx: MockContext) {
  const rng = ctx.rng('sharing');
  const now = ctx.now;
  const feeds = new Map<string, FeedRecord>();
  const entries = new Map<string, Map<string, S.PublishedEntry>>();
  const allow = new Map<string, S.AllowView>();
  const disclosures = new Map<string, DisclosureRecord>();

  const feed = (
    f: Partial<FeedRecord['feed']> &
      Pick<FeedRecord['feed'], 'name' | 'purpose' | 'kinds' | 'format' | 'audience'>,
    createdAgo: number,
  ): FeedRecord => {
    const rec: FeedRecord = {
      feed: {
        id: typedId(rng, 'fed'),
        description: null,
        recipient: null,
        min_confidence: 50,
        max_ttl_secs: 7 * 86_400,
        max_entries: 100_000,
        publication: 'active',
        approval: null,
        created_by: 'dev-soc-lead',
        created_at: iso(now - createdAgo),
        delivery: {
          enabled: f.audience === 'internal',
          sent: 0,
          detail:
            f.audience === 'internal'
              ? 'Internal consumers pull the feed.'
              : 'Delivery outside is off until a second person approves.',
        },
        ...f,
      },
      revision: 1,
    };
    feeds.set(rec.feed.id, rec);
    entries.set(rec.feed.id, new Map());
    return rec;
  };

  const block = feed(
    {
      name: 'Firewall block list',
      description:
        'Addresses that reached an exploit stage on a decoy. Consumed by the edge firewalls.',
      purpose: 'blocking',
      kinds: ['address', 'network'],
      format: 'plain',
      audience: 'internal',
      min_confidence: 60,
    },
    60 * DAY,
  );
  const proxy = feed(
    {
      name: 'Proxy block list',
      description: `Payload hosts fetched by attackers. ${HOSTILE.markup}`,
      purpose: 'blocking',
      kinds: ['url', 'domain'],
      format: 'plain',
      audience: 'internal',
      min_confidence: 60,
    },
    50 * DAY,
  );
  const edr = feed(
    {
      name: 'EDR indicator list',
      purpose: 'indicator_set',
      kinds: ['file_hash', 'address', 'domain', 'client_fingerprint'],
      format: 'csv',
      audience: 'internal',
      min_confidence: 40,
      max_ttl_secs: 30 * 86_400,
    },
    40 * DAY,
  );
  const cti = feed(
    {
      name: 'CTI partner exchange',
      description: 'Indicators shared with a partner CTI platform (illustrative recipient).',
      purpose: 'indicator_set',
      kinds: ['address', 'url', 'file_hash'],
      format: 'stix',
      audience: 'external',
      recipient: 'Partner CTI exchange (example)',
      publication: 'pending_approval',
      created_by: 'dev-intel-1',
      approval: request(
        { id: 'dev-intel-1', displayName: '', email: '', roles: [], grants: [] },
        'Partner asked for our exploitation indicators for the edge-device campaign.',
        now - 3 * HOUR,
      ),
    },
    3 * HOUR,
  );
  const misp = feed(
    {
      name: 'Sector MISP community',
      purpose: 'indicator_set',
      kinds: ['address', 'file_hash'],
      format: 'misp',
      audience: 'external',
      recipient: 'Sector sharing community (example)',
      publication: 'active',
      created_by: 'dev-intel-1',
      approval: {
        ...request(
          { id: 'dev-intel-1', displayName: '', email: '', roles: [], grants: [] },
          'Membership agreement signed; indicators only, no internals.',
          now - 30 * DAY,
        ),
        verdict: 'approve',
        decided_by: 'dev-soc-lead',
        decided_at: iso(now - 29 * DAY),
        comment: 'Checked the recipient and the format.',
      },
      delivery: { enabled: true, sent: 412, detail: 'Delivered by the publication engine.' },
    },
    30 * DAY,
  );
  feed(
    {
      name: 'Regional CERT feed',
      purpose: 'indicator_set',
      kinds: ['address'],
      format: 'csv',
      audience: 'external',
      recipient: 'Regional CERT (example)',
      publication: 'rejected',
      created_by: 'dev-analyst-2',
      approval: {
        ...request(
          { id: 'dev-analyst-2', displayName: '', email: '', roles: [], grants: [] },
          'Share the scanning sources with the regional CERT.',
          now - 12 * DAY,
        ),
        verdict: 'reject',
        decided_by: 'dev-intel-1',
        decided_at: iso(now - 11 * DAY),
        comment: 'Mostly research scanners: no value for the recipient.',
      },
    },
    12 * DAY,
  );

  // Entries from the world's sessions.
  const put = (rec: FeedRecord, e: Omit<S.PublishedEntry, 'feed_id'>) => {
    entries.get(rec.feed.id)?.set(e.key, { ...e, feed_id: rec.feed.id });
  };
  const byIp = new Map<string, (typeof ctx.world.sessions)[number][]>();
  for (const s of ctx.world.sessions) {
    if (s.hostile || !s.summary.source_ip) continue;
    const rank = STAGES.indexOf(s.summary.max_stage ?? 'check');
    if (rank < 1) continue;
    if (s.summary.source_class === 'research_scanner' || s.summary.source_class === 'own_tooling')
      continue;
    const list = byIp.get(s.summary.source_ip) ?? [];
    list.push(s);
    byIp.set(s.summary.source_ip, list);
  }
  let n = 0;
  for (const [ip, list] of byIp) {
    if (n++ >= 120) break;
    const last = list[0];
    const first = list[list.length - 1];
    if (!last || !first) continue;
    const stage = list
      .map((s) => s.summary.max_stage ?? 'check')
      .sort((a, b) => STAGES.indexOf(b) - STAGES.indexOf(a))[0];
    const vulns = [...new Set(list.flatMap((s) => s.summary.vulns ?? []))];
    const e: Omit<S.PublishedEntry, 'feed_id'> = {
      key: `address:${ip}`,
      kind: 'address',
      value: ip,
      algorithm: null,
      method: null,
      confidence: Math.min(100, 60 + list.length * 5),
      first_seen: iso(first.startedMs),
      last_seen: iso(last.startedMs),
      expires: iso(last.startedMs + 7 * DAY),
      source_class: sourceClassOf(last.summary.source_class),
      max_stage: stage ?? null,
      honey_credential: false,
      tags: vulns.length ? ['exploit'] : [],
      vulns,
      sessions: list.slice(0, MAX_SESSIONS_KEPT).map((s) => s.summary.id),
      session_count: list.length,
      published_at: iso(first.startedMs + 5 * MINUTE),
      published_by: 'dev-soc-lead',
      updated_at: iso(last.startedMs + 5 * MINUTE),
    };
    if (Date.parse(e.expires) > now) {
      put(block, e);
      if (n % 3 === 0) put(misp, { ...e, published_by: 'dev-intel-1' });
      if (n % 4 === 0)
        put(edr, { ...e, published_by: 'dev-intel-1', expires: iso(last.startedMs + 30 * DAY) });
    }
  }
  let u = 0;
  for (const s of ctx.world.sessions) {
    if (u >= 30) break;
    if (s.hostile || (s.summary.max_stage ?? 'check') !== 'payload_delivery') continue;
    const path = s.facets.urls[0];
    if (!path || !s.summary.source_ip) continue;
    u++;
    const host = u % 3 === 0 ? `stage2-${rng.id(5)}.example` : s.summary.source_ip;
    const value = `http://${host}${path.startsWith('/') ? path : `/${path}`}`;
    put(proxy, {
      key: `url:${value}`,
      kind: 'url',
      value,
      algorithm: null,
      method: null,
      confidence: 80,
      first_seen: iso(s.startedMs),
      last_seen: iso(s.startedMs),
      expires: iso(Math.max(now + HOUR, s.startedMs + 7 * DAY)),
      source_class: sourceClassOf(s.summary.source_class),
      max_stage: 'payload_delivery',
      honey_credential: false,
      tags: ['payload'],
      vulns: s.summary.vulns ?? [],
      sessions: [s.summary.id],
      session_count: 1,
      published_at: iso(s.startedMs + 10 * MINUTE),
      published_by: 'dev-analyst-2',
      updated_at: iso(s.startedMs + 10 * MINUTE),
    });
  }
  const hostileUrl = `http://203.0.113.66/cgi-bin/${HOSTILE.markup}`;
  const anySession = ctx.world.sessions[0];
  if (anySession)
    put(proxy, {
      key: `url:${hostileUrl}`,
      kind: 'url',
      value: hostileUrl,
      algorithm: null,
      method: null,
      confidence: 70,
      first_seen: iso(now - 2 * DAY),
      last_seen: iso(now - DAY),
      expires: iso(now + 5 * DAY),
      source_class: 'exploit_sprayer',
      max_stage: 'payload_delivery',
      honey_credential: false,
      tags: ['payload', 'hostile-fixture'],
      vulns: [],
      sessions: [anySession.summary.id],
      session_count: 1,
      published_at: iso(now - DAY),
      published_by: 'dev-analyst-2',
      updated_at: iso(now - DAY),
    });
  for (let i = 0; i < 12; i++) {
    const s = ctx.world.sessions[i * 50];
    if (!s) break;
    const value = fakeSha256(`artifact:${i}`);
    put(edr, {
      key: `file_hash:sha256:${value}`,
      kind: 'file_hash',
      value,
      algorithm: 'sha256',
      method: null,
      confidence: 90,
      first_seen: iso(s.startedMs),
      last_seen: iso(s.startedMs),
      expires: iso(Math.max(now + DAY, s.startedMs + 30 * DAY)),
      source_class: sourceClassOf(s.summary.source_class),
      max_stage: 'execution',
      honey_credential: false,
      tags: ['dropper'],
      vulns: s.summary.vulns ?? [],
      sessions: [s.summary.id],
      session_count: 1,
      published_at: iso(s.startedMs + HOUR),
      published_by: 'dev-intel-1',
      updated_at: iso(s.startedMs + HOUR),
    });
    if (i % 4 === 0) {
      const fp = fakeSha256(`ja3:${i}`).slice(0, 32);
      put(edr, {
        key: `client_fingerprint:ja3:${fp}`,
        kind: 'client_fingerprint',
        value: fp,
        algorithm: null,
        method: 'ja3',
        confidence: 65,
        first_seen: iso(s.startedMs),
        last_seen: iso(s.startedMs),
        expires: iso(Math.max(now + DAY, s.startedMs + 30 * DAY)),
        source_class: sourceClassOf(s.summary.source_class),
        max_stage: null,
        honey_credential: false,
        tags: ['tls-client'],
        vulns: [],
        sessions: [s.summary.id],
        session_count: 1,
        published_at: iso(s.startedMs + HOUR),
        published_by: 'dev-intel-1',
        updated_at: iso(s.startedMs + HOUR),
      });
    }
  }
  void cti;

  // Allow-list: the world's research scanners, CDNs, shared egress, our own names.
  const allowEntry = (
    e: Pick<S.AllowView, 'category' | 'kind' | 'value' | 'note'> & Partial<S.AllowView>,
    ago: number,
  ) => {
    const id = typedId(rng, 'alw');
    allow.set(id, {
      id,
      algorithm: null,
      method: null,
      created_by: 'dev-soc-lead',
      created_at: iso(now - ago),
      revision: 1,
      etag: etagFor(id, 1),
      ...e,
    });
  };
  const scanners = ctx.world.actors.filter((a) => a.sourceClass === 'research_scanner');
  for (const [i, a] of scanners.slice(0, 4).entries())
    for (const ip of a.ips.slice(0, 2))
      allowEntry(
        {
          category: 'research_scanner',
          kind: 'network',
          value: `${ip}/32`,
          note: `Declared research scanner (${a.name}).`,
        },
        (40 - i) * DAY,
      );
  allowEntry(
    {
      category: 'content_delivery',
      kind: 'domain',
      value: 'cdn.example',
      note: 'Content-delivery network used by our own sites.',
    },
    90 * DAY,
  );
  allowEntry(
    {
      category: 'shared_egress',
      kind: 'network',
      value: '198.51.100.240/28',
      note: 'Mobile carrier NAT pool shared by thousands of customers.',
    },
    80 * DAY,
  );
  allowEntry(
    { category: 'own_organisation', kind: 'domain', value: 'soc.example', note: 'Our own names.' },
    120 * DAY,
  );
  allowEntry(
    {
      category: 'partner',
      kind: 'domain',
      value: 'partner.example',
      note: `Partner portal. ${HOSTILE.attribute}`,
    },
    70 * DAY,
  );
  allowEntry(
    {
      category: 'operator',
      kind: 'hash',
      value: fakeSha256('empty-installer'),
      algorithm: 'sha256',
      note: `Legitimate installer seen in lures: ${HOSTILE.bidiFileName}`,
    },
    20 * DAY,
  );

  // Disclosures (W7).
  const nov = ctx.world.novelty;
  const sess = ctx.world.sessions
    .filter((s) => !s.hostile)
    .slice(0, 3)
    .map((s) => s.summary.id);
  const disclosure = (
    d: Partial<DisclosureRecord['d']> &
      Pick<DisclosureRecord['d'], 'title' | 'recipient' | 'approval'>,
  ) => {
    const id = typedId(rng, 'dsc');
    const files: S.ManifestFile[] = (
      [
        ['report.md', 'text/markdown', 4200, true],
        ['request.txt', 'text/plain', 1800, true],
        ['details.json', 'application/json', 2600, true],
        ['custody.json', 'application/json', 380, false],
      ] as const
    ).map(([name, media_type, size, redacted]) => ({
      name,
      media_type,
      size,
      sha256: fakeSha256(`${id}:${name}`),
      redacted: redacted && !(d.include_internals ?? false),
    }));
    registerDisclosurePackage(ctx, id, files, fakeSha256(`${id}:manifest`));
    const rec: DisclosureRecord = {
      d: {
        id,
        recipient_kind: 'vendor',
        product: 'Edge VPN appliance (example)',
        protocol: 'http',
        include_internals: false,
        redactions: 3,
        package: {
          format: 'rshoney-disclosure/1',
          reference: id,
          created: d.approval.requested_at,
          created_by: d.approval.requested_by,
          files,
          manifest_sha256: fakeSha256(`${id}:manifest`),
        },
        state: 'pending_approval',
        delivery: 'not_sent',
        delivery_detail: null,
        sessions: sess,
        novelty_candidate: nov[0]?.id ?? null,
        ...d,
      },
      revision: 1,
    };
    disclosures.set(id, rec);
  };
  disclosure({
    title: 'Pre-authentication request crashing the VPN portal web service',
    recipient: 'Appliance vendor PSIRT (example)',
    approval: request(
      { id: 'dev-intel-1', displayName: '', email: '', roles: [], grants: [] },
      'Lab replay reproduces a crash on the patched reference: candidate unknown flaw.',
      now - 5 * HOUR,
    ),
  });
  disclosure({
    title: `Unexpected file write through the upload handler ${HOSTILE.markup}`,
    recipient: 'National CERT (example)',
    recipient_kind: 'cert',
    product: 'File transfer server (example)',
    state: 'approved',
    delivery: 'held',
    delivery_detail:
      'No disclosure channel is configured: the package is kept inside the organisation.',
    novelty_candidate: nov[1]?.id ?? null,
    approval: {
      ...request(
        { id: 'dev-analyst-2', displayName: '', email: '', roles: [], grants: [] },
        'Confirmed in the lab on two builds.',
        now - 6 * DAY,
      ),
      verdict: 'approve',
      decided_by: 'dev-intel-1',
      decided_at: iso(now - 5 * DAY),
      comment: 'Package checked: no internals.',
    },
  });
  disclosure({
    title: 'Authentication bypass candidate on a management interface',
    recipient: 'Appliance vendor PSIRT (example)',
    state: 'rejected',
    redactions: 0,
    novelty_candidate: nov[2]?.id ?? null,
    approval: {
      ...request(
        { id: 'dev-intel-1', displayName: '', email: '', roles: [], grants: [] },
        'Replay shows the bypass on the unpatched build.',
        now - 9 * DAY,
      ),
      verdict: 'reject',
      decided_by: 'dev-soc-lead',
      decided_at: iso(now - 8 * DAY),
      comment: 'Already public (vendor advisory); no need to disclose.',
    },
  });
  return { feeds, entries, allow, disclosures };
}

/**
 * Registers the members of a disclosure package (and its manifest) with the object store, so the
 * disclosure page downloads them through `downloadObject`. Members are illustrative documents.
 */
function registerDisclosurePackage(
  ctx: MockContext,
  id: string,
  files: readonly S.ManifestFile[],
  manifestSha: string,
) {
  for (const f of files)
    ctx.objects.put(f.sha256, {
      producer: 'sharing',
      mediaType: f.media_type,
      bytes: () =>
        illustrativeDocument('disclosure_member', {
          package: id,
          name: f.name,
          redacted: f.redacted,
        }),
    });
  ctx.objects.put(manifestSha, {
    producer: 'sharing',
    mediaType: 'application/json',
    bytes: () =>
      illustrativeDocument('disclosure_manifest', {
        reference: id,
        files: files.map((f) => ({ name: f.name, sha256: f.sha256, size: f.size })),
      }),
  });
}

export default defineMock((ctx) => {
  const { feeds, entries, allow, disclosures } = seed(ctx);
  const rng = ctx.rng('sharing-changes');
  const now = ctx.now;
  const decoyAddresses = new Set(ctx.world.decoys.map((d) => d.ip));
  const decoyHosts = new Set(ctx.world.decoys.map((d) => d.host.toLowerCase()));

  const detailOf = (r: FeedRecord): S.FeedDetail => ({
    ...r.feed,
    effective_publication: effectivePublication(r.feed, now),
    entry_count: entries.get(r.feed.id)?.size ?? 0,
    revision: r.revision,
    etag: etagFor(r.feed.id, r.revision),
  });
  // Why the workers hold values back from their feeds (`refused`), on every feed and entry.
  const held = ctx.hasFault('lists_unreadable')
    ? { refused: 'allow entry ale_illustrative: value: not a network' }
    : {};
  const viewOf = (r: FeedRecord): S.FeedView => {
    const { delivery: _delivery, ...rest } = detailOf(r);
    void _delivery;
    const { entry_count: _count, ...view } = rest;
    void _count;
    return { ...view, ...held };
  };
  const disclosureOf = (r: DisclosureRecord): S.DisclosureView => ({
    ...r.d,
    effective_state: effectiveState(r.d, now),
    revision: r.revision,
    etag: etagFor(r.d.id, r.revision),
  });
  const loadFeed = (id: string) => {
    const r = feeds.get(id);
    if (!r) problem('not_found', 'no such feed');
    return r;
  };
  const loadDisclosure = (id: string) => {
    const r = disclosures.get(id);
    if (!r) problem('not_found', 'no such disclosure');
    return r;
  };

  const feedSpec: ListSpec<S.FeedView> = {
    catalog: FEED_CATALOG,
    fields: {
      id: (f) => f.id,
      name: (f) => f.name,
      purpose: (f) => f.purpose,
      kind: (f) => f.kinds,
      format: (f) => f.format,
      audience: (f) => f.audience,
      recipient: (f) => f.recipient ?? null,
      publication: (f) => f.publication,
      created_by: (f) => f.created_by,
      created_at: (f) => f.created_at,
    },
    freeText: (f) => [f.name, f.description ?? ''],
    id: (f) => f.id,
  };
  const entrySpec: ListSpec<S.PublishedEntry> = {
    catalog: ENTRY_CATALOG,
    fields: {
      key: (e) => e.key,
      feed: (e) => e.feed_id,
      kind: (e) => e.kind,
      value: (e) => e.value,
      address: (e) => (e.kind === 'address' ? e.value : null),
      confidence: (e) => e.confidence,
      first_seen: (e) => e.first_seen,
      last_seen: (e) => e.last_seen,
      expires: (e) => e.expires,
      source_class: (e) => e.source_class,
      stage: (e) => e.max_stage ?? null,
      honey_credential: (e) => e.honey_credential,
      tag: (e) => e.tags,
      vuln: (e) => e.vulns,
      session: (e) => e.sessions,
      published_by: (e) => e.published_by,
    },
    freeText: (e) => [e.value],
    id: (e) => e.key,
  };
  const allowSpec: ListSpec<S.AllowView> = {
    catalog: ALLOW_CATALOG,
    fields: {
      id: (a) => a.id,
      category: (a) => a.category,
      kind: (a) => a.kind,
      value: (a) => a.value,
      note: (a) => a.note,
      created_by: (a) => a.created_by,
      created_at: (a) => a.created_at,
    },
    freeText: (a) => [a.value, a.note],
    id: (a) => a.id,
  };
  const feedKeySpec: ListSpec<S.FeedKeyView> = {
    catalog: FEED_KEY_CATALOG,
    fields: {
      id: (k) => k.id,
      name: (k) => k.name,
      created_at: (k) => k.created_at,
    },
    freeText: (k) => [k.name],
    id: (k) => k.id,
  };
  const disclosureSpec: ListSpec<S.DisclosureView> = {
    catalog: DISCLOSURE_CATALOG,
    fields: {
      id: (d) => d.id,
      recipient: (d) => d.recipient,
      recipient_kind: (d) => d.recipient_kind,
      title: (d) => d.title,
      product: (d) => d.product,
      state: (d) => d.state,
      delivery: (d) => d.delivery,
      requested_by: (d) => d.approval.requested_by,
      decided_by: (d) => d.approval.decided_by ?? null,
      requested_at: (d) => d.approval.requested_at,
      include_internals: (d) => d.include_internals,
      session: (d) => d.sessions ?? [],
    },
    freeText: (d) => [d.title, d.product],
    id: (d) => d.id,
  };

  /** Strings that must not leave (decoy addresses and host names), as the opsec filter knows them. */
  const scrub = (text: string): [string, number] => {
    let count = 0;
    let out = text;
    for (const needle of [...decoyAddresses, ...decoyHosts]) {
      if (!needle) continue;
      const parts = out.split(needle);
      if (parts.length > 1) {
        count += parts.length - 1;
        out = parts.join('[redacted]');
      }
    }
    return [out, count];
  };

  // Keys a consumer reads a feed with: the token is only in the answer that creates it.
  const feedKeys = new Map<string, S.FeedKeyView[]>();
  const keyView = (
    feedId: string,
    name: string,
    createdBy: string,
    createdAt: number,
    expiresAt: number,
  ): S.FeedKeyView => {
    const id = typedId(rng, 'fky');
    return {
      id,
      feed_id: feedId,
      name,
      created_by: createdBy,
      created_at: iso(createdAt),
      expires_at: iso(expiresAt),
      last_used_at: null,
      last_used_from: null,
      revoked_at: null,
      revoked_by: null,
      revision: 1,
      etag: etagFor(id, 1),
    };
  };
  const [firstFeed] = [...feeds.values()].map((r) => r.feed.id);
  if (firstFeed)
    feedKeys.set(firstFeed, [
      {
        ...keyView(firstFeed, 'edge-firewall', 'dev-soc-lead', now - 30 * DAY, now + 60 * DAY),
        last_used_at: iso(now - 60_000),
        last_used_from: '203.0.113.10',
      },
    ]);

  /** The feed, checked against `If-Match`, unless the pipeline writes it. */
  const writable = (req: { ifMatch: string | null; path: { id: string } }) => {
    const cur = loadFeed(req.path.id);
    checkIfMatch(req, etagFor(cur.feed.id, cur.revision));
    if (cur.feed.origin === 'pipeline')
      problem('conflict', 'this feed is written by the pipeline and is read-only through the API');
    return cur;
  };
  const entryOf = (feedId: string, key: string) => {
    const rec = loadFeed(feedId);
    if (rec.feed.origin === 'pipeline')
      problem('conflict', 'this feed is written by the pipeline and is read-only through the API');
    const e = entries.get(rec.feed.id)?.get(key);
    if (!e) problem('not_found', 'no such feed entry');
    return e;
  };
  const entryRevisions = new Map<string, number>();
  const entryView = (e: S.PublishedEntry): S.FeedEntryView => {
    const revision = entryRevisions.get(`${e.feed_id}/${e.key}`) ?? 1;
    return { ...e, revision, etag: `"entry-${revision}-${Date.parse(e.updated_at)}"` };
  };
  const allowOf = (req: { ifMatch: string | null; path: { id: string } }) => {
    const cur = allow.get(req.path.id);
    if (!cur) problem('not_found', 'no such allow-list entry');
    checkIfMatch(req, cur.etag);
    return cur;
  };

  return {
    catalogs: {
      listFeedKeys: FEED_KEY_CATALOG,
      listFeeds: FEED_CATALOG,
      listFeedEntries: ENTRY_CATALOG,
      listAllowEntries: ALLOW_CATALOG,
      listDisclosures: DISCLOSURE_CATALOG,
    },
    handlers: {
      listFeeds: (req) => listPage(req, [...feeds.values()].map(viewOf), feedSpec),

      getFeed: (req) => {
        const body = { ...detailOf(loadFeed(req.path.id)), ...held };
        return { status: 200, body, etag: body.etag };
      },

      createFeed: (req) => {
        const b = req.body;
        checkText('name', b.name, 1, 200);
        if (b.description) checkText('description', b.description, 0, 2000);
        if (b.kinds.length === 0)
          problem('validation_failed', 'at least one kind', {
            errors: [field('kinds', 'at least one kind')],
          });
        const minConfidence = b.min_confidence ?? 0;
        if (minConfidence > 100)
          problem('validation_failed', '0 to 100', {
            errors: [field('min_confidence', '0 to 100')],
          });
        const ttl = b.max_ttl_secs ?? 604_800;
        if (ttl < 3600 || ttl > 90 * 86_400)
          problem('validation_failed', '1 hour to 90 days', {
            errors: [field('max_ttl_secs', '1 hour to 90 days, in seconds')],
          });
        const maxEntries = b.max_entries ?? 100_000;
        if (maxEntries < 1 || maxEntries > 1_000_000)
          problem('validation_failed', '1 to 1 000 000', {
            errors: [field('max_entries', '1 to 1 000 000')],
          });
        const audience = b.audience ?? 'internal';
        let publication: S.PublicationState = 'active';
        let approval: S.TwoPerson | null = null;
        let recipient: string | null = null;
        if (audience === 'internal') {
          if (b.recipient)
            problem('validation_failed', 'only external feeds have a recipient', {
              errors: [field('recipient', 'only external feeds have a recipient')],
            });
        } else {
          if (!b.recipient)
            problem('validation_failed', 'an external feed names its recipient', {
              errors: [field('recipient', 'an external feed names its recipient')],
            });
          checkText('recipient', b.recipient, 1, 200);
          approval = request(req.principal, b.reason ?? '', now);
          publication = 'pending_approval';
          recipient = b.recipient.trim();
        }
        const rec: FeedRecord = {
          feed: {
            id: typedId(rng, 'fed'),
            name: b.name.trim(),
            description: b.description?.trim() || null,
            purpose: b.purpose,
            kinds: [...b.kinds],
            format: b.format,
            audience,
            recipient,
            min_confidence: minConfidence,
            max_ttl_secs: ttl,
            max_entries: maxEntries,
            publication,
            approval,
            created_by: req.principal?.id ?? 'unknown',
            created_at: iso(now),
            delivery: {
              enabled: audience === 'internal',
              sent: 0,
              detail:
                audience === 'internal'
                  ? 'Internal consumers pull the feed.'
                  : 'Delivery outside is off until a second person approves.',
            },
          },
          revision: 1,
        };
        feeds.set(rec.feed.id, rec);
        entries.set(rec.feed.id, new Map());
        const body = detailOf(rec);
        return { status: 201, body, etag: body.etag };
      },

      decideFeedPublication: (req) => {
        const cur = loadFeed(req.path.id);
        checkIfMatch(req, etagFor(cur.feed.id, cur.revision));
        if (!cur.feed.approval)
          problem('approval_not_pending', 'an internal feed has no two-person request');
        if (cur.feed.publication !== 'pending_approval') problem('approval_not_pending');
        const decided = decide(req.principal, cur.feed.approval, req.body, now);
        const approve = req.body.verdict === 'approve';
        const next: FeedRecord = {
          feed: {
            ...cur.feed,
            approval: decided,
            publication: approve ? 'active' : 'rejected',
            delivery: approve
              ? {
                  enabled: true,
                  sent: 0,
                  detail: 'Delivery switched on by the publication engine.',
                }
              : { enabled: false, sent: 0, detail: 'External publication was refused.' },
          },
          revision: cur.revision + 1,
        };
        feeds.set(next.feed.id, next);
        const body = detailOf(next);
        return { status: 200, body, etag: body.etag };
      },

      listFeedEntries: (req) => {
        const f = loadFeed(req.path.id);
        return listPage(req, [...(entries.get(f.feed.id)?.values() ?? [])], entrySpec);
      },

      addFeedEntries: (req) => {
        const list = req.body.entries;
        if (list.length === 0 || list.length > MAX_CANDIDATES)
          problem('validation_failed', `1 to ${MAX_CANDIDATES} candidates per request`, {
            errors: [field('entries', `1 to ${MAX_CANDIDATES} candidates per request`)],
          });
        const rec = loadFeed(req.path.id);
        const state = effectivePublication(rec.feed, now);
        if (state === 'rejected' || state === 'expired')
          problem('conflict', 'publication of this feed was refused or not decided in time');
        const existing = entries.get(rec.feed.id) ?? new Map<string, S.PublishedEntry>();
        entries.set(rec.feed.id, existing);
        const feed = detailOf(rec);
        const allowList = [...allow.values()];
        const report: S.SubmitReport = {
          feed_id: rec.feed.id,
          accepted: [],
          rejected: [],
          warnings: [],
          entry_count: 0,
        };
        const who = req.principal?.id ?? 'unknown';
        list.forEach((cand, index) => {
          const v = judge(cand, {
            now,
            feed,
            allow: allowList,
            decoyAddresses,
            decoyHosts,
            existing,
          });
          if (!v.ok) {
            report.rejected.push({ index, reason: v.reason, detail: v.detail, key: v.key });
            return;
          }
          for (const w of v.warnings) report.warnings.push({ index, detail: w });
          const ev = cand.evidence ?? [];
          const stage = ev
            .flatMap((e) => (e.stage ? [e.stage] : []))
            .sort((a, b) => STAGES.indexOf(b) - STAGES.indexOf(a))[0];
          const prev = existing.get(v.c.key);
          const sessions = [
            ...new Set([...(prev?.sessions ?? []), ...ev.map((e) => e.session_id)]),
          ].slice(0, MAX_SESSIONS_KEPT);
          const entry: S.PublishedEntry = {
            feed_id: rec.feed.id,
            key: v.c.key,
            kind: v.c.kind,
            value: v.c.value,
            algorithm: v.c.algorithm,
            method: v.c.method,
            confidence: Math.max(prev?.confidence ?? 0, cand.confidence),
            first_seen:
              prev && prev.first_seen < cand.first_seen ? prev.first_seen : cand.first_seen,
            last_seen: prev && prev.last_seen > cand.last_seen ? prev.last_seen : cand.last_seen,
            expires: iso(Math.max(prev ? Date.parse(prev.expires) : 0, v.expires)),
            source_class: cand.source_class,
            max_stage: stage ?? prev?.max_stage ?? null,
            honey_credential:
              (prev?.honey_credential ?? false) || ev.some((e) => e.honey_credential),
            tags: [...new Set([...(prev?.tags ?? []), ...v.tags])],
            vulns: [...new Set([...(prev?.vulns ?? []), ...ev.flatMap((e) => e.vulns ?? [])])],
            sessions,
            session_count: Math.max(prev?.session_count ?? 0, sessions.length),
            published_at: prev?.published_at ?? iso(now),
            published_by: prev?.published_by ?? who,
            updated_at: iso(now),
          };
          existing.set(v.c.key, entry);
          report.accepted.push({ index, key: v.c.key, merged: !!prev });
        });
        report.entry_count = existing.size;
        return { status: 200, body: report };
      },

      updateFeed: (req) => {
        const cur = writable(req);
        const b = req.body;
        const external = cur.feed.audience === 'external';
        const widening = [
          b.kinds,
          b.format,
          b.min_confidence,
          b.max_ttl_secs,
          b.max_entries,
          b.tlp,
        ].some((v) => v !== undefined && v !== null);
        if (external && widening)
          problem(
            'conflict',
            'only the name and the description of an external feed change; anything else takes ' +
              'a new feed and its second person',
          );
        if (b.name != null) checkText('name', b.name, 1, 200);
        if (b.description != null) checkText('description', b.description, 0, 2000);
        if (b.kinds && b.kinds.length === 0)
          problem('validation_failed', 'at least one kind', {
            errors: [field('kinds', 'at least one kind')],
          });
        const next: FeedRecord = {
          feed: {
            ...cur.feed,
            ...(b.name != null ? { name: b.name.trim() } : {}),
            ...(b.description != null ? { description: b.description.trim() || null } : {}),
            ...(b.kinds ? { kinds: [...b.kinds] } : {}),
            ...(b.format ? { format: b.format } : {}),
            ...(b.min_confidence != null ? { min_confidence: b.min_confidence } : {}),
            ...(b.max_ttl_secs != null ? { max_ttl_secs: b.max_ttl_secs } : {}),
            ...(b.max_entries != null ? { max_entries: b.max_entries } : {}),
            ...(b.tlp ? { tlp: b.tlp } : {}),
          },
          revision: cur.revision + 1,
        };
        feeds.set(next.feed.id, next);
        const body = detailOf(next);
        return { status: 200, body, etag: body.etag };
      },

      deleteFeed: (req) => {
        const cur = writable(req);
        feeds.delete(cur.feed.id);
        entries.delete(cur.feed.id);
        return { status: 204, body: undefined };
      },

      getFeedEntry: (req) => {
        const view = entryView(entryOf(req.path.id, req.query.key ?? ''));
        return { status: 200, body: view, etag: view.etag };
      },

      updateFeedEntry: (req) => {
        const before = entryOf(req.path.id, req.query.key ?? '');
        checkIfMatch(req, entryView(before).etag);
        const feed = loadFeed(req.path.id).feed;
        const b = req.body;
        const next = { ...before, updated_at: iso(now) };
        if (b.expires) {
          const at = Date.parse(b.expires);
          if (!(at > now && at <= now + feed.max_ttl_secs * 1000))
            problem('validation_failed', 'expires: in the future, within the maximum lifetime', {
              errors: [field('expires', "in the future, within the feed's maximum lifetime")],
            });
          next.expires = b.expires;
        }
        if (b.confidence != null) {
          if (b.confidence > 100)
            problem('validation_failed', '0 to 100', {
              errors: [field('confidence', '0 to 100')],
            });
          next.confidence = b.confidence;
        }
        if (b.tags) {
          if (!b.tags.every((t) => /^[A-Za-z0-9_.:/=-]{1,64}$/.test(t)))
            problem('validation_failed', 'tags: letters, digits and `_.:/=-`', {
              errors: [field('tags', 'letters, digits and `_.:/=-`')],
            });
          next.tags = [...b.tags];
        }
        entries.get(feed.id)?.set(next.key, next);
        const id = `${next.feed_id}/${next.key}`;
        entryRevisions.set(id, (entryRevisions.get(id) ?? 1) + 1);
        const view = entryView(next);
        return { status: 200, body: view, etag: view.etag };
      },

      withdrawFeedEntries: (req) => {
        const rec = loadFeed(req.path.id);
        if (rec.feed.origin === 'pipeline')
          problem(
            'conflict',
            'the pipeline writes this feed; add an allow-list entry to stop a value being served',
          );
        checkText('reason', req.body.reason, 1, 1000);
        const held = entries.get(rec.feed.id) ?? new Map<string, S.PublishedEntry>();
        const withdrawn: string[] = [];
        const notFound: string[] = [];
        for (const key of new Set(req.body.keys)) {
          (held.delete(key) ? withdrawn : notFound).push(key);
        }
        return {
          status: 200,
          body: { withdrawn, not_found: notFound, unannounced: [], entry_count: held.size },
        };
      },

      listFeedKeys: (req) => {
        loadFeed(req.path.id);
        return listPage(req, feedKeys.get(req.path.id) ?? [], feedKeySpec);
      },

      createFeedKey: (req) => {
        const rec = loadFeed(req.path.id);
        checkText('name', req.body.name, 1, 200);
        if (effectivePublication(rec.feed, now) !== 'active')
          problem('conflict', 'this feed is not published');
        const expires = req.body.expires_at ? Date.parse(req.body.expires_at) : now + 90 * DAY;
        if (!(expires > now && expires <= now + 365 * DAY))
          problem('validation_failed', 'expires_at: in the future, within 365 days', {
            errors: [field('expires_at', 'in the future, within 365 days')],
          });
        const key = keyView(
          rec.feed.id,
          req.body.name.trim(),
          req.principal?.id ?? 'unknown',
          now,
          expires,
        );
        feedKeys.set(rec.feed.id, [...(feedKeys.get(rec.feed.id) ?? []), key]);
        return {
          status: 201,
          body: { token: `rshf_${key.id}.${rng.id(40)}`, key },
          etag: key.etag,
        };
      },

      revokeFeedKey: (req) => {
        const list = feedKeys.get(req.path.id) ?? [];
        const key = list.find((k) => k.id === req.path.key);
        if (!key) problem('not_found', 'no such feed key');
        if (key.revoked_at) problem('conflict', 'the key is already revoked');
        key.revoked_at = iso(now);
        key.revoked_by = req.principal?.id ?? 'unknown';
        return { status: 204, body: undefined };
      },

      updateAllowEntry: (req) => {
        const cur = allowOf(req);
        const b = req.body;
        if (b.note != null && b.note.length > 1000)
          problem('validation_failed', 'at most 1000 characters', {
            errors: [field('note', 'at most 1000 characters')],
          });
        if (b.value != null) checkText('value', b.value, 1, 200);
        const revision = cur.revision + 1;
        const next: S.AllowView = {
          ...cur,
          ...(b.category ? { category: b.category } : {}),
          ...(b.value != null ? { value: b.value.trim() } : {}),
          ...(b.note != null ? { note: b.note.trim() } : {}),
          updated_at: iso(now),
          revision,
          etag: etagFor(cur.id, revision),
        };
        allow.set(cur.id, next);
        return { status: 200, body: { ...next, ...held }, etag: next.etag };
      },

      deleteAllowEntry: (req) => {
        allow.delete(allowOf(req).id);
        return { status: 204, body: undefined };
      },

      listAllowEntries: (req) =>
        listPage(
          req,
          [...allow.values()].map((a) => ({ ...a, ...held })),
          allowSpec,
        ),

      createAllowEntry: (req) => {
        const b = req.body;
        if ((b.note ?? '').length > 1000)
          problem('validation_failed', 'at most 1000 characters', {
            errors: [field('note', 'at most 1000 characters')],
          });
        if (b.note) checkText('note', b.note, 0, 1000);
        let value = b.value.trim();
        const bad: (m: string) => never = (m) =>
          problem('validation_failed', m, { errors: [field('value', m)] });
        if (b.kind === 'network') {
          const c = canonical({ kind: value.includes('/') ? 'network' : 'address', value });
          if (typeof c === 'string') bad('a network or an address');
          value = c.kind === 'address' ? `${c.value}/32` : c.value;
        } else if (b.kind === 'domain') {
          const c = canonical({ kind: 'domain', value });
          if (typeof c === 'string') bad('a domain name');
          value = c.value;
        } else if (b.kind === 'hash') {
          const c = canonical({ kind: 'file_hash', value, algorithm: b.algorithm ?? null });
          if (typeof c === 'string') bad('a hex digest of the named algorithm');
          value = c.value;
        } else {
          const c = canonical({ kind: 'client_fingerprint', value, method: b.method ?? null });
          if (typeof c === 'string') bad('a fingerprint with its method');
          value = c.value;
        }
        if ([...allow.values()].some((a) => a.kind === b.kind && a.value === value))
          problem('validation_failed', 'already on the allow-list', {
            errors: [field('value', 'already on the allow-list')],
          });
        const id = typedId(rng, 'alw');
        const view: S.AllowView = {
          id,
          category: b.category,
          kind: b.kind,
          value,
          algorithm: b.kind === 'hash' ? (b.algorithm ?? 'sha256') : null,
          method: b.kind === 'fingerprint' ? (b.method ?? null) : null,
          note: (b.note ?? '').trim(),
          created_by: req.principal?.id ?? 'unknown',
          created_at: iso(now),
          revision: 1,
          etag: etagFor(id, 1),
        };
        allow.set(id, view);
        return { status: 201, body: { ...view, ...held }, etag: view.etag };
      },

      listDisclosures: (req) =>
        listPage(req, [...disclosures.values()].map(disclosureOf), disclosureSpec),

      getDisclosure: (req) => {
        const body = disclosureOf(loadDisclosure(req.path.id));
        return { status: 200, body, etag: body.etag };
      },

      createDisclosure: (req) => {
        const b = req.body;
        checkText('recipient', b.recipient, 1, 200);
        checkText('title', b.title, 1, 300);
        checkText('summary', b.summary, 1, 20_000);
        checkText('product', b.product, 1, 200);
        checkList('affected_builds', b.affected_builds ?? [], 100, 200);
        checkList('unaffected_builds', b.unaffected_builds ?? [], 100, 200);
        checkList('related', b.related ?? [], 50, 200);
        checkText('lab_result', b.lab_result, 1, 20_000);
        checkText('contact', b.contact, 1, 300);
        if (!/^[a-z0-9-]{1,32}$/.test(b.protocol))
          problem('validation_failed', 'protocol: 1 to 32 characters `[a-z0-9-]`', {
            errors: [field('protocol', '1 to 32 characters `[a-z0-9-]`')],
          });
        if ((b.sessions ?? []).length > 100)
          problem('validation_failed', 'at most 100 sessions', {
            errors: [field('sessions', 'at most 100 sessions')],
          });
        if (b.request_base64 && !/^[A-Za-z0-9+/]*={0,2}$/.test(b.request_base64))
          problem('validation_failed', 'not standard base64', {
            errors: [field('request_base64', 'not standard base64')],
          });
        const approval = request(req.principal, b.reason, now);
        const internals = b.include_internals ?? false;
        if (internals) {
          const who = req.principal ? whoAmIFor(req.principal, now) : null;
          if (!decidePermission(who, 'deception.manage', now).allowed)
            problem('forbidden', 'keeping internals needs deception.manage', {
              requiredPermission: 'deception.manage',
            });
        }
        const id = typedId(rng, 'dsc');
        let redactions = 0;
        let title = b.title.trim();
        let product = b.product.trim();
        if (!internals) {
          const parts = [b.title, b.summary, b.product, b.lab_result, b.contact].map(scrub);
          redactions = parts.reduce((n, [, c]) => n + c, 0);
          title = scrub(title)[0];
          product = scrub(product)[0];
        }
        const files: S.ManifestFile[] = (
          [
            ['report.md', 'text/markdown', 1200 + b.summary.length],
            ...(b.request_base64
              ? ([['request.txt', 'text/plain', 400 + b.request_base64.length]] as const)
              : []),
            ['details.json', 'application/json', 900 + b.lab_result.length],
            ['custody.json', 'application/json', 380],
          ] as const
        ).map(([name, media_type, size]) => ({
          name,
          media_type,
          size,
          sha256: fakeSha256(`${id}:${name}`),
          redacted: !internals && name !== 'custody.json',
        }));
        registerDisclosurePackage(ctx, id, files, fakeSha256(`${id}:manifest`));
        const rec: DisclosureRecord = {
          d: {
            id,
            recipient: b.recipient.trim(),
            recipient_kind: b.recipient_kind,
            title,
            product,
            protocol: b.protocol,
            sessions: [...(b.sessions ?? [])],
            novelty_candidate: b.novelty_candidate ?? null,
            include_internals: internals,
            redactions,
            package: {
              format: 'rshoney-disclosure/1',
              reference: id,
              created: iso(now),
              created_by: approval.requested_by,
              files,
              manifest_sha256: fakeSha256(`${id}:manifest`),
            },
            state: 'pending_approval',
            delivery: 'not_sent',
            delivery_detail: null,
            approval,
          },
          revision: 1,
        };
        disclosures.set(id, rec);
        const body = disclosureOf(rec);
        return { status: 201, body, etag: body.etag };
      },

      decideDisclosure: (req) => {
        const cur = loadDisclosure(req.path.id);
        checkIfMatch(req, etagFor(cur.d.id, cur.revision));
        if (cur.d.state !== 'pending_approval') problem('approval_not_pending');
        const decided = decide(req.principal, cur.d.approval, req.body, now);
        const approve = req.body.verdict === 'approve';
        const next: DisclosureRecord = {
          d: {
            ...cur.d,
            approval: decided,
            state: approve ? 'approved' : 'rejected',
            delivery: approve ? 'held' : 'not_sent',
            delivery_detail: approve
              ? 'No disclosure channel is configured: the package is kept inside the organisation.'
              : null,
          },
          revision: cur.revision + 1,
        };
        disclosures.set(next.d.id, next);
        const body = disclosureOf(next);
        return { status: 200, body, etag: body.etag };
      },
    },
  };
});
