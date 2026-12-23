/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `cases` API module over the shared world: cases whose items name the world's
 * sessions, token trips and file digests (alerts are `alr_…` identifiers the detection mock may
 * not know), notes and a timeline; changes with entity tags; evidence exports (202 record, then
 * a manifest of SHA-256 digests and a custody record); two-way synchronisation with an
 * illustrative external case tool. Validation mirrors crates/rsh-api/src/modules/cases.
 */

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
} from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import { labelledId } from '@/api/mock/world';
import { illustrativeDocument } from '@/api/mock/objects';
import type * as S from '@/api/schemas';
import type { Rng } from '@/lib/random';
import { CASE_CATALOG, EVIDENCE_EXPORT_CATALOG } from './catalog';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** `case_legal_days` where no retention mock says otherwise. */
const LEGAL_DAYS = 395;
/** Largest artifact index the mock's file events name. */
const NAMED_ARTIFACTS = 64;

/** The `art_…` identifier the mock's file events give the world's artifact `index`. */
export function artifactName(seed: number, index: number): string {
  return labelledId(`${seed}:artifact-name:${index}`, 'art');
}

/** Name of the illustrative external case tool. */
export const MOCK_CASE_TOOL = 'case-tool';
/** Most items on a case and timeline entries kept (crates/rsh-api cases model). */
const MAX_ITEMS = 2000;
const MAX_TIMELINE = 5000;
const MAX_TAGS = 32;

interface CaseRecord {
  value: Omit<S.CaseView, 'etag' | 'revision'>;
  revision: number;
}

interface ExportRecord {
  view: S.EvidenceExportView;
  /** Reads before the packager reports it ready (the 202 record says `queued`). */
  pendingReads: number;
}

const field = (f: string, message: string): S.FieldProblem => ({
  location: 'body',
  field: f,
  message,
});

/** The API's `check_text`: `min` to `max` characters, no control characters but LF and tab. */
export function checkText(name: string, value: string, min: number, max: number): void {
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

function checkAssignee(v: string): void {
  if (!/^(user|team):[A-Za-z0-9_.@:-]{1,128}$/.test(v))
    problem('validation_failed', 'assignee: `user:<subject>` or `team:<name>`', {
      errors: [
        field('assignee', '`user:<subject>` or `team:<name>` (1 to 128 of `[A-Za-z0-9_.@:-]`)'),
      ],
    });
}

function checkTags(tags: readonly string[]): void {
  if (tags.length > MAX_TAGS)
    problem('validation_failed', `at most ${MAX_TAGS} tags`, {
      errors: [field('tags', `at most ${MAX_TAGS} tags`)],
    });
  if (tags.some((t) => !/^[A-Za-z0-9_.:/=-]{1,64}$/.test(t)))
    problem('validation_failed', 'tags: 1 to 64 of `[A-Za-z0-9_.:/=-]` each', {
      errors: [field('tags', '1 to 64 of `[A-Za-z0-9_.:/=-]` each')],
    });
}

function record(c: CaseRecord['value'], at: number, by: string, action: string, detail?: string) {
  const timeline = c.timeline ?? [];
  timeline.push({ at: iso(at), by, action, detail: detail ?? null });
  if (timeline.length > MAX_TIMELINE) {
    timeline.splice(0, timeline.length - MAX_TIMELINE);
    c.timeline_truncated = true;
  }
  c.timeline = timeline;
}

/** A deep copy of JSON data (records are never shared with answers). */
function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function viewOf(r: CaseRecord): S.CaseView {
  return {
    ...r.value,
    items: [...(r.value.items ?? [])],
    timeline: [...(r.value.timeline ?? [])],
    tags: [...(r.value.tags ?? [])],
    revision: r.revision,
    etag: etagFor(r.value.id, r.revision),
  };
}

function rowOf(r: CaseRecord): S.CaseRow {
  const v = r.value;
  return {
    id: v.id,
    title: v.title,
    status: v.status,
    severity: v.severity ?? null,
    assignee: v.assignee ?? null,
    tags: [...(v.tags ?? [])],
    item_count: (v.items ?? []).length,
    external: v.external ?? null,
    created_by: v.created_by,
    created_at: v.created_at,
    updated_at: v.updated_at,
    closed_at: v.closed_at ?? null,
    ...(v.legal_hold ? { legal_hold: v.legal_hold } : {}),
    revision: r.revision,
    etag: etagFor(v.id, r.revision),
  };
}

/**
 * The digest an artifact item is stored under: a SHA-256 as given, or the file an `art_…`
 * identifier names in the stored file events.
 */
function artifactDigestOf(ctx: MockContext, ref: string): string {
  if (/^[0-9a-fA-F]{64}$/.test(ref)) return ref.toLowerCase();
  const named = ctx.world.artifacts
    .slice(0, NAMED_ARTIFACTS)
    .find((a) => artifactName(ctx.seed, a.index) === ref);
  if (named) return named.sha256;
  const message =
    "no stored event names a file by this identifier: paste the file's SHA-256 (64 " +
    'hexadecimal characters) instead';
  return problem('validation_failed', message, { errors: [field('ref_id', message)] });
}

/** Digests of the world's captured files that sessions dropped (`World.artifacts`), for artifact items. */
function artifactDigests(ctx: MockContext, limit: number): string[] {
  return ctx.world.artifacts
    .filter((a) => a.sessionIds.length > 0 && a.index !== 0)
    .slice(0, limit)
    .map((a) => a.sha256);
}

const TEAMS = ['team:network', 'team:identity', 'team:soc', 'team:workplace'] as const;
const PEOPLE = ['dev-soc-lead', 'dev-analyst-2', 'dev-intel-1', 'dev-responder'] as const;

/** Case titles, built from the world's vulnerabilities and decoys (no product banner). */
function titleFor(rng: Rng, ctx: MockContext, i: number): string {
  const s = ctx.world.sessions[(i * 37) % Math.max(1, ctx.world.sessions.length)];
  const vuln = s?.summary.vulns?.[0];
  const decoy = s?.summary.decoy_id;
  const pick = rng.int(0, 3);
  if (pick === 0 && vuln) return `Exploitation of ${vuln} against an exposed product`;
  if (pick === 1 && decoy) return `Internal decoy ${decoy} touched from a workstation`;
  if (pick === 2) return `Honey credential reused on a production system`;
  return `Credential spraying from residential proxies`;
}

function seedCases(ctx: MockContext) {
  const rng = ctx.rng('cases');
  const store = new Map<string, CaseRecord>();
  const exports = new Map<string, ExportRecord>();
  const sessions = ctx.world.sessions.filter((s) => !s.hostile);
  const digests = artifactDigests(ctx, 12);
  const trips = ctx.world.tokenTrips;
  const hostileSession = ctx.world.hostileSessionIds[0];

  // The world's cases (`World.cases`): their identifiers and alerts are the ones the alerting mock
  // shows, so a case named by an alert opens here and an alert item opens there.
  ctx.world.cases.forEach((seed, i) => {
    const created = ctx.now - (i * 19 + rng.int(1, 18)) * HOUR - rng.int(0, 50) * MINUTE;
    const by = PEOPLE[i % PEOPLE.length] ?? 'dev-soc-lead';
    const id = seed.id;
    const status: S.CaseStatus = i % 5 === 4 ? 'closed' : i % 3 === 1 ? 'investigating' : 'open';
    const severity: S.Severity =
      (['critical', 'high', 'medium', 'low'] as const)[i % 4] ?? 'medium';
    const title =
      i === 2
        ? `Payload host ${HOSTILE.markup}`
        : i === 5
          ? `Lure file ${HOSTILE.bidiFileName}`
          : titleFor(rng, ctx, i);
    const value: CaseRecord['value'] = {
      id,
      title,
      description:
        i === 2
          ? `Copied from an alert: ${HOSTILE.scriptUrl} ${HOSTILE.template}`
          : 'Illustrative case generated by the mock.',
      status,
      severity,
      assignee: i % 4 === 3 ? null : i % 2 === 0 ? (TEAMS[i % TEAMS.length] ?? null) : `user:${by}`,
      tags: i % 3 === 0 ? ['w1', 'exposure'] : i % 3 === 1 ? ['internal'] : [],
      items: [],
      timeline: [],
      timeline_truncated: false,
      external: null,
      resolution: status === 'closed' ? 'Contained: devices patched and sources blocked.' : null,
      closed_at: null,
      created_by: by,
      created_at: iso(created),
      updated_by: by,
      updated_at: iso(created),
    };
    record(value, created, by, 'opened');
    let at = created;
    const add = (kind: S.CaseItemKind, ref: string | null, text: string | null = null) => {
      at += rng.int(2, 40) * MINUTE;
      const item: S.CaseItem = {
        id: typedId(rng, 'itm'),
        kind,
        ref_id: ref,
        note_id: kind === 'note' ? typedId(rng, 'not') : null,
        text,
        added_by: by,
        added_at: iso(at),
      };
      value.items?.push(item);
      record(value, at, by, 'item_added', ref ? `${kind} ${ref}` : kind);
    };
    const s1 = sessions[(i * 7) % Math.max(1, sessions.length)];
    const s2 = sessions[(i * 7 + 3) % Math.max(1, sessions.length)];
    if (s1) add('session', s1.summary.id, i === 0 ? 'First request of the campaign.' : null);
    if (s2 && i % 2 === 0) add('session', s2.summary.id);
    for (const alert of seed.alertIds) add('alert', alert);
    const digest = digests[i % Math.max(1, digests.length)];
    if (digest && i % 3 === 0) add('artifact', digest, 'Second stage fetched by the decoy.');
    const trip = trips[i % Math.max(1, trips.length)];
    if (trip && i % 4 === 1) add('token_trip', trip.id);
    if (i === 2 && hostileSession) add('session', hostileSession);
    add(
      'note',
      null,
      i === 2
        ? `Attacker string seen in the request: ${HOSTILE.markup} ${HOSTILE.attribute}`
        : i === 5
          ? `File name as sent: ${HOSTILE.bidiFileName} (${HOSTILE.traversal})`
          : 'Owners of the affected devices notified; waiting for patch confirmation.',
    );
    if (value.assignee) {
      at += 5 * MINUTE;
      record(value, at, by, 'assigned', value.assignee);
    }
    if (status !== 'open') {
      at += 30 * MINUTE;
      record(value, at, by, 'status', status);
      if (status === 'closed') {
        value.closed_at = iso(at);
        value.retain_until = iso(at + LEGAL_DAYS * DAY);
      }
    }
    if (i === 3) {
      at += 15 * MINUTE;
      const reason = 'Complaint filed: keep everything until the ruling.';
      value.legal_hold = { reason, set_at: iso(at), set_by: 'dev-soc-lead' };
      record(value, at, 'dev-soc-lead', 'legal_hold_set', reason);
    }
    if (i % 3 === 0) {
      at += 10 * MINUTE;
      const key = `CASE-${String(100 + i).padStart(6, '0')}`;
      value.external = {
        system: MOCK_CASE_TOOL,
        key,
        url: `https://cases.example/browse/${key}`,
        synced_at: iso(at),
      };
      record(value, at, by, 'synced', `${MOCK_CASE_TOOL} ${key}`);
    }
    value.updated_at = iso(Math.min(at, ctx.now - MINUTE));
    store.set(id, { value, revision: (value.timeline ?? []).length });
  });

  // One packaged export on the first case.
  const first = [...store.values()][0];
  if (first) {
    const view = buildExport(
      ctx,
      rng,
      first,
      'Handed to the incident response team.',
      false,
      'dev-soc-lead',
    );
    view.requested_at = iso(Date.parse(first.value.updated_at) - 5 * MINUTE);
    exports.set(view.id, { view, pendingReads: 0 });
    record(
      first.value,
      Date.parse(view.requested_at),
      'dev-soc-lead',
      'evidence_exported',
      view.id,
    );
    first.revision += 1;
  }
  return { store, exports };
}

/** The packager's answer: the files of the package with their digests, and the custody record. */
function buildExport(
  ctx: MockContext,
  rng: Rng,
  rec: CaseRecord,
  reason: string,
  redact: boolean,
  by: string,
): S.EvidenceExportView {
  const id = typedId(rng, 'evx');
  const files: S.ManifestFile[] = [
    { name: 'case.json', media_type: 'application/json', size: 1800, sha256: '', redacted: redact },
    ...(rec.value.items ?? []).map((it, n) => ({
      name: `items/${String(n + 1).padStart(4, '0')}-${it.kind}.json`,
      media_type: 'application/json',
      size: 600 + n * 37,
      sha256: '',
      redacted: redact,
    })),
    {
      name: 'custody.json',
      media_type: 'application/json',
      size: 420,
      sha256: '',
      redacted: false,
    },
  ].map((f) => ({ ...f, sha256: fakeSha256(`${id}:${f.name}`) }));
  const manifestSha = fakeSha256(`${id}:manifest`);
  registerPackage(ctx, id, rec, files, manifestSha, redact);
  return {
    id,
    case_id: rec.value.id,
    reason,
    redact_internals: redact,
    case_revision: rec.revision,
    job: `evidence:${id}`,
    requested_by: by,
    requested_at: iso(ctx.now),
    status: {
      job: `evidence:${id}`,
      state: 'ready',
      detail: null,
      finished_at: iso(ctx.now),
      manifest: {
        format: 'rshoney-evidence/1',
        reference: id,
        created: iso(ctx.now),
        created_by: by,
        files,
        manifest_sha256: manifestSha,
      },
    },
  };
}

/**
 * Registers the members of an evidence package (and its manifest) with the object store, so the
 * evidence panel downloads them through `downloadObject`. Members are illustrative JSON
 * documents built from the case as it was packaged; redacted packages leave internal fields out.
 */
function registerPackage(
  ctx: MockContext,
  id: string,
  rec: CaseRecord,
  files: readonly S.ManifestFile[],
  manifestSha: string,
  redact: boolean,
) {
  const snapshot = structuredClone(rec.value);
  const items = snapshot.items ?? [];
  const member = (f: S.ManifestFile, n: number) => () => {
    if (f.name === 'case.json')
      return illustrativeDocument('case', {
        package: id,
        case: {
          id: snapshot.id,
          title: snapshot.title,
          status: snapshot.status,
          severity: snapshot.severity ?? null,
          ...(redact ? {} : { assignee: snapshot.assignee ?? null, tags: snapshot.tags ?? [] }),
        },
      });
    if (f.name === 'custody.json')
      return illustrativeDocument('custody', {
        package: id,
        files: files.filter((x) => x.name !== 'custody.json').map((x) => [x.name, x.sha256]),
      });
    const item = items[n - 1];
    return illustrativeDocument('case_item', {
      package: id,
      item: item ? { kind: item.kind, ref_id: item.ref_id ?? null, text: item.text ?? null } : null,
    });
  };
  files.forEach((f, n) =>
    ctx.objects.put(f.sha256, { producer: 'cases', mediaType: f.media_type, bytes: member(f, n) }),
  );
  ctx.objects.put(manifestSha, {
    producer: 'cases',
    mediaType: 'application/json',
    bytes: () =>
      illustrativeDocument('evidence_manifest', {
        reference: id,
        files: files.map((f) => ({ name: f.name, sha256: f.sha256, size: f.size })),
      }),
  });
}

const EXPORT_SPEC: ListSpec<S.EvidenceExport> = {
  catalog: EVIDENCE_EXPORT_CATALOG,
  fields: {
    id: (e) => e.id,
    requested_by: (e) => e.requested_by,
    requested_at: (e) => e.requested_at,
  },
  freeText: (e) => [e.reason],
  id: (e) => e.id,
};

function caseSpec(store: Map<string, CaseRecord>): ListSpec<S.CaseRow> {
  const items = (r: S.CaseRow) => store.get(r.id)?.value.items ?? [];
  return {
    catalog: CASE_CATALOG,
    fields: {
      id: (r) => r.id,
      title: (r) => r.title,
      status: (r) => r.status,
      severity: (r) => r.severity ?? null,
      assignee: (r) => r.assignee ?? null,
      tag: (r) => r.tags,
      'item.kind': (r) => items(r).map((i) => i.kind),
      item: (r) => items(r).flatMap((i) => (i.ref_id ? [i.ref_id] : [])),
      external: (r) => r.external?.key ?? null,
      created_by: (r) => r.created_by,
      created_at: (r) => r.created_at,
      updated_at: (r) => r.updated_at,
    },
    freeText: (r) => [r.title, store.get(r.id)?.value.description ?? ''],
    id: (r) => r.id,
  };
}

const AT_REF = {
  alert: /^alr_[0-7][0-9a-hjkmnp-tv-z]{25}$/,
  session: /^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$/,
  artifact: /^(art_[0-7][0-9a-hjkmnp-tv-z]{25}|[0-9a-fA-F]{64})$/,
  token_trip: /^trp_[0-7][0-9a-hjkmnp-tv-z]{25}$/,
} as const;

const REF_MESSAGE = {
  alert: 'not an alert identifier',
  session: 'not a session identifier',
  artifact: 'an artifact is named by its SHA-256 (64 hexadecimal characters)',
  token_trip: 'not a token trip identifier',
} as const;

export default defineMock((ctx) => {
  const { store, exports } = seedCases(ctx);
  const rng = ctx.rng('cases-changes');
  const spec = caseSpec(store);
  /** The external tool's side: a case changed there after our last sync. */
  const remote = new Map<string, S.RemoteCase>();
  const linked = [...store.values()].find((r) => r.value.external && r.value.status !== 'closed');
  if (linked?.value.external) {
    remote.set(linked.value.external.key, {
      key: linked.value.external.key,
      status: 'investigating',
      assignee: 'user:dev-responder',
      updated_at: iso(ctx.now - 2 * MINUTE),
      url: linked.value.external.url ?? null,
    });
  }
  let nextKey = 900;

  const load = (id: string) => {
    const r = store.get(id);
    if (!r) problem('not_found', 'no such case');
    return r;
  };
  const by = (p: { id: string } | null) => p?.id ?? 'unknown';

  const holdRevision = (id: string) => {
    const hold = store.get(id)?.value.legal_hold;
    return hold ? Date.parse(hold.set_at) : null;
  };
  ctx.caseHolds = {
    revision: holdRevision,
    lift: (id, who) => {
      const cur = load(id);
      const next: CaseRecord['value'] = clone(cur.value);
      delete next.legal_hold;
      record(next, ctx.now, who, 'legal_hold_lifted');
      next.updated_by = who;
      next.updated_at = iso(ctx.now);
      store.set(id, { value: next, revision: cur.revision + 1 });
    },
    kept: (id) => {
      const c = store.get(id)?.value;
      if (!c) return null;
      if (c.legal_hold) return 'on legal hold';
      if (c.status !== 'closed') return null;
      const until = c.retain_until
        ? Date.parse(c.retain_until)
        : c.closed_at
          ? Date.parse(c.closed_at) + (ctx.caseLegalDays?.() ?? LEGAL_DAYS) * DAY
          : null;
      return until === null || until > ctx.now ? 'closed and inside its legal period' : null;
    },
  };

  /** The items as read now: an alert's cut list of sessions is said on its item. */
  const readItems = (items: S.CaseItem[] | undefined): S.CaseItem[] =>
    (items ?? []).map((item) => {
      if (item.kind !== 'alert' || !item.ref_id) return item;
      const found = ctx.alertSessions?.(item.ref_id);
      return found ? { ...item, sessions_total: found.total } : item;
    });
  const read = (r: CaseRecord): S.CaseView => {
    const view = viewOf(r);
    return { ...view, items: readItems(view.items) };
  };

  return {
    catalogs: { listCases: CASE_CATALOG, listCaseEvidenceExports: EVIDENCE_EXPORT_CATALOG },
    handlers: {
      listCases: (req) => listPage(req, [...store.values()].map(rowOf), spec),

      listCaseEvidenceExports: (req) => {
        const rec = load(req.path.id);
        const rows = [...exports.values()]
          .map((e) => e.view)
          .filter((v) => v.case_id === rec.value.id)
          .map(({ status: _status, ...row }) => {
            void _status;
            return row;
          });
        return listPage(req, rows, EXPORT_SPEC);
      },

      createCase: (req) => {
        const b = req.body;
        checkText('title', b.title, 1, 300);
        if (b.description) checkText('description', b.description, 0, 20_000);
        if (b.assignee) checkAssignee(b.assignee);
        checkTags(b.tags ?? []);
        const who = by(req.principal);
        const value: CaseRecord['value'] = {
          id: typedId(rng, 'cas'),
          title: b.title.trim(),
          description: b.description?.trim() ?? null,
          status: 'open',
          severity: b.severity ?? null,
          assignee: b.assignee ?? null,
          tags: [...(b.tags ?? [])],
          items: [],
          timeline: [],
          timeline_truncated: false,
          external: null,
          resolution: null,
          closed_at: null,
          created_by: who,
          created_at: iso(ctx.now),
          updated_by: who,
          updated_at: iso(ctx.now),
        };
        record(value, ctx.now, who, 'opened');
        const r = { value, revision: 1 };
        store.set(value.id, r);
        const view = viewOf(r);
        return { status: 201, body: view, etag: view.etag };
      },

      getCase: (req) => {
        const view = read(load(req.path.id));
        return { status: 200, body: view, etag: view.etag };
      },

      holdCase: (req) => {
        checkText('reason', req.body.reason, 1, 1000);
        const cur = load(req.path.id);
        // Said again on a held case: the hold stays as it is.
        if (cur.value.legal_hold) {
          const view = read(cur);
          return { status: 200, body: view, etag: view.etag };
        }
        const who = by(req.principal);
        const reason = req.body.reason.trim();
        const next: CaseRecord['value'] = clone(cur.value);
        next.legal_hold = { reason, set_at: iso(ctx.now), set_by: who };
        record(next, ctx.now, who, 'legal_hold_set', reason);
        next.updated_by = who;
        next.updated_at = iso(ctx.now);
        const r = { value: next, revision: cur.revision + 1 };
        store.set(next.id, r);
        const view = read(r);
        return { status: 200, body: view, etag: view.etag };
      },

      updateCase: (req) => {
        const cur = load(req.path.id);
        checkIfMatch(req, etagFor(cur.value.id, cur.revision));
        const b = req.body;
        const next: CaseRecord['value'] = clone(cur.value);
        const who = by(req.principal);
        if (b.title !== undefined && b.title !== null) {
          checkText('title', b.title, 1, 300);
          next.title = b.title.trim();
        }
        if (b.description !== undefined && b.description !== null) {
          checkText('description', b.description, 0, 20_000);
          next.description = b.description.trim() || null;
        }
        if (b.severity) next.severity = b.severity;
        if ('assignee' in b) {
          if (b.assignee) checkAssignee(b.assignee);
          next.assignee = b.assignee ?? null;
        }
        if (b.tags) {
          checkTags(b.tags);
          next.tags = [...b.tags];
        }
        const status = b.status ?? cur.value.status;
        if (b.resolution !== undefined && b.resolution !== null) {
          if (status !== 'closed')
            problem('validation_failed', 'only a closed case has a resolution', {
              errors: [field('resolution', 'only a closed case has a resolution')],
            });
          checkText('resolution', b.resolution, 1, 2000);
        }
        if (status === 'closed' && cur.value.status !== 'closed') {
          if (!b.resolution)
            problem('validation_failed', 'closing a case needs a resolution', {
              errors: [field('resolution', 'closing a case needs a resolution')],
            });
          next.resolution = b.resolution.trim();
          next.closed_at = iso(ctx.now);
          next.retain_until = iso(ctx.now + (ctx.caseLegalDays?.() ?? LEGAL_DAYS) * DAY);
        } else if (status === 'closed') {
          if (b.resolution) next.resolution = b.resolution.trim();
        } else {
          next.resolution = null;
          next.closed_at = null;
          delete next.retain_until;
        }
        next.status = status;
        const changes: [string, string | undefined][] = [];
        if (next.status !== cur.value.status) changes.push(['status', next.status]);
        if ((next.assignee ?? null) !== (cur.value.assignee ?? null))
          changes.push(['assigned', next.assignee ?? undefined]);
        if (next.title !== cur.value.title) changes.push(['retitled', undefined]);
        if ((next.description ?? null) !== (cur.value.description ?? null))
          changes.push(['described', undefined]);
        if ((next.severity ?? null) !== (cur.value.severity ?? null))
          changes.push(['severity', next.severity ?? undefined]);
        if ((next.tags ?? []).join(',') !== (cur.value.tags ?? []).join(','))
          changes.push(['tagged', undefined]);
        if (changes.length === 0)
          problem('validation_failed', 'nothing to change', {
            errors: [field('body', 'nothing to change')],
          });
        for (const [action, detail] of changes) record(next, ctx.now, who, action, detail);
        next.updated_by = who;
        next.updated_at = iso(ctx.now);
        const r = { value: next, revision: cur.revision + 1 };
        store.set(next.id, r);
        const view = read(r);
        return { status: 200, body: view, etag: view.etag };
      },

      addCaseItem: (req) => {
        const b = req.body;
        let ref: string | null = null;
        let text: string | null = null;
        if (b.kind === 'note') {
          if (b.ref_id)
            problem('validation_failed', 'a note names no object', {
              errors: [field('ref_id', 'a note names no object')],
            });
          checkText('text', b.text ?? '', 1, 20_000);
          text = (b.text ?? '').trim();
        } else {
          if (b.text) checkText('text', b.text, 0, 2000);
          const r = b.ref_id?.trim();
          if (!r)
            problem('validation_failed', 'this kind of item names the object it attaches', {
              errors: [field('ref_id', 'this kind of item names the object it attaches')],
            });
          if (r.length > 128 || !AT_REF[b.kind].test(r))
            problem('validation_failed', REF_MESSAGE[b.kind], {
              errors: [field('ref_id', REF_MESSAGE[b.kind])],
            });
          if (b.kind === 'session' && !ctx.world.session(r))
            problem('validation_failed', 'no such session', {
              errors: [field('ref_id', 'no such session')],
            });
          ref = b.kind === 'artifact' ? artifactDigestOf(ctx, r) : r;
          text = b.text?.trim() || null;
        }
        const cur = load(req.path.id);
        if (cur.value.status === 'closed')
          problem('conflict', 'the case is closed; reopen it first');
        if ((cur.value.items ?? []).length >= MAX_ITEMS)
          problem('conflict', `a case holds at most ${MAX_ITEMS} items`);
        if (ref && (cur.value.items ?? []).some((i) => i.kind === b.kind && i.ref_id === ref))
          problem('already_exists', 'this object is already attached to the case');
        const who = by(req.principal);
        const item: S.CaseItem = {
          id: typedId(rng, 'itm'),
          kind: b.kind,
          ref_id: ref,
          note_id: b.kind === 'note' ? typedId(rng, 'not') : null,
          text,
          added_by: who,
          added_at: iso(ctx.now),
        };
        const next = clone(cur.value);
        next.items = [...(next.items ?? []), item];
        record(next, ctx.now, who, 'item_added', ref ? `${b.kind} ${ref}` : b.kind);
        next.updated_by = who;
        next.updated_at = iso(ctx.now);
        const r = { value: next, revision: cur.revision + 1 };
        store.set(next.id, r);
        const alert = b.kind === 'alert' && ref ? ctx.alertSessions?.(ref) : null;
        return {
          status: 201,
          body: {
            case_id: next.id,
            item: alert ? { ...item, sessions_total: alert.total } : item,
            case_revision: r.revision,
            case_etag: etagFor(next.id, r.revision),
            ...(alert ? { evidence_sessions: alert.coverage } : {}),
          },
        };
      },

      exportCaseEvidence: (req) => {
        checkText('reason', req.body.reason, 1, 1000);
        const cur = load(req.path.id);
        const who = by(req.principal);
        const view = buildExport(
          ctx,
          rng,
          cur,
          req.body.reason.trim(),
          req.body.redact_internals ?? false,
          who,
        );
        exports.set(view.id, { view, pendingReads: 1 });
        record(cur.value, ctx.now, who, 'evidence_exported', view.id);
        cur.revision += 1;
        // The packager has only queued it: the 202 record says so; the next read is ready.
        return {
          status: 202,
          body: {
            ...view,
            status: {
              job: view.job,
              state: 'queued',
              detail: null,
              finished_at: null,
              manifest: null,
            },
          },
        };
      },

      getCaseEvidenceExport: (req) => {
        const rec = exports.get(req.path.export_id);
        if (!rec || rec.view.case_id !== req.path.id)
          problem('not_found', 'no such evidence export');
        if (rec.pendingReads > 0) {
          rec.pendingReads -= 1;
          return {
            status: 200,
            body: {
              ...rec.view,
              status: {
                job: rec.view.job,
                state: 'queued',
                detail: null,
                finished_at: null,
                manifest: null,
              },
            },
          };
        }
        return { status: 200, body: rec.view };
      },

      syncCase: (req) => {
        const cur = load(req.path.id);
        const who = by(req.principal);
        const tool = `system:${MOCK_CASE_TOOL}`;
        const next = clone(cur.value);
        const applied: string[] = [];
        const key = next.external?.system === MOCK_CASE_TOOL ? next.external.key : null;
        const there = key ? remote.get(key) : undefined;
        if (there && Date.parse(there.updated_at) > Date.parse(cur.value.updated_at)) {
          if (there.status && there.status !== next.status) {
            if (there.status === 'closed') {
              next.closed_at = iso(ctx.now);
              next.resolution ??= `Closed in ${MOCK_CASE_TOOL}.`;
            } else {
              next.closed_at = null;
              next.resolution = null;
            }
            next.status = there.status;
            record(next, ctx.now, tool, 'status', there.status);
            applied.push('status');
          }
          if (there.assignee && there.assignee !== next.assignee) {
            next.assignee = there.assignee;
            record(next, ctx.now, tool, 'assigned', there.assignee);
            applied.push('assignee');
          }
        }
        const k = key ?? `CASE-${String(nextKey++).padStart(6, '0')}`;
        const pushed: S.RemoteCase = {
          key: k,
          status: next.status,
          assignee: next.assignee ?? null,
          updated_at: iso(ctx.now),
          url: `https://cases.example/browse/${k}`,
        };
        remote.set(k, pushed);
        next.external = {
          system: MOCK_CASE_TOOL,
          key: k,
          url: pushed.url ?? null,
          synced_at: iso(ctx.now),
        };
        record(next, ctx.now, who, 'synced', `${MOCK_CASE_TOOL} ${k}`);
        next.updated_by = who;
        next.updated_at = iso(ctx.now);
        const r = { value: next, revision: cur.revision + 1 };
        store.set(next.id, r);
        const view = viewOf(r);
        return { status: 202, body: { case: view, remote: pushed, applied }, etag: view.etag };
      },
    },
  };
});
