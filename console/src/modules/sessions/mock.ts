/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `sessions` API module over the shared world: search with the filter grammar,
 * session detail, replay frames, evidence download (the sealed manifest and the packet capture it
 * lists, the capture withheld as the API withholds it when the session holds a credential;
 * captured content refused), session actions (202) and saved searches with entity tags; the
 * custody record (a sealed manifest whose seal is "valid, key not pinned"), lab evidence (one
 * completed replay for HTTP sessions whose first answer differs on the unpatched reference) and
 * the SIEM hunt of a session, artifact or directory match (built with the console's own hunt
 * writer: the real API writes its own text).
 */

import {
  checkIfMatch,
  defineMock,
  etagFor,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockPrincipal,
} from '@/api/mock/kit';
import { decidePermission } from '@/api/access';
import { whoAmIFor } from '@/api/mock/mockTransport';
import { serveObject } from '@/api/mock/objects';
import { pcapDigestOf, type MockSession } from '@/api/mock/world';
import type * as S from '@/api/schemas';
import { fromBase64, toBase64, utf8 } from '@/lib/bytes';
import { buildHunt } from '@/lib/hunt';
import { sha256Hex } from '@/lib/sha256';
import { SAVED_SEARCH_CATALOG, SESSION_CATALOG } from './catalog';

const DAY = 86_400_000;

/** Whether the capture of a session is withheld from this caller: it holds a credential. */
function captureWithheld(
  ctx: MockContext,
  principal: MockPrincipal | null | undefined,
  row: MockSession,
): boolean {
  if ((row.summary.credential_count ?? 0) === 0) return false;
  const who = principal ? whoAmIFor(principal, ctx.now) : null;
  return !decidePermission(who, 'credentials.cleartext', ctx.now).allowed;
}

/** The custody record of a session: its recording manifest, seal, chain and audit trail. */
/** An RFC 3339 time with nine fraction digits, as the recorder's manifest writes it. */
function nanoTime(t: string): string {
  return t.replace(
    /(?:\.(\d{1,9}))?Z$/,
    (_, f: string | undefined) => `.${(f ?? '').padEnd(9, '0')}Z`,
  );
}

function custodyOf(
  ctx: MockContext,
  row: MockSession,
  detail: S.SessionDetail,
  withheld: boolean,
): S.SessionCustody {
  const id = row.summary.id;
  // The link the API calls `capture` is the sealed manifest; no link, no recording.
  const capture = detail.links.find((l) => l.kind === 'capture');
  const manifest = capture?.sha256 ?? '';
  const sequence = Math.abs(hashOf(id)) % 400;
  const at = Date.parse(row.summary.started_at);
  const audit: S.CustodyEvent[] = [
    { action: 'session.recorded', actor: 'rsh-recorder', actor_kind: 'system', offset: 0 },
    { action: 'session.read', actor: 'analyst-1', actor_kind: 'user', offset: 3_600_000 },
    {
      action: 'evidence.download',
      actor: 'analyst-1',
      actor_kind: 'user',
      offset: 3_700_000,
    },
  ].map((e, i, all) => ({
    seq: 1000 + sequence * 10 + i,
    at: iso(Math.min(ctx.now, (Number.isFinite(at) ? at : ctx.now) + e.offset)),
    actor: e.actor,
    actor_kind: e.actor_kind as S.PrincipalKind,
    action: e.action,
    object_kind: i === 2 ? 'object' : 'session',
    outcome: 'success',
    record_hash: sha256Hex(utf8(`${id}:audit:${i}`)),
    prev_hash: sha256Hex(utf8(`${id}:audit:${i - 1}:${all.length}`)),
  }));
  return {
    session: id,
    decoy_id: row.summary.decoy_id,
    generated_at: iso(ctx.now),
    audit,
    audit_truncated: false,
    recording: capture && {
      manifest_sha256: manifest,
      held: true,
      digest_verified: true,
      size: 2_048,
      format: 'rsh-recording/1',
      software: 'rsh-recorder 0.1.0',
      manifest_session_id: id,
      started_at: nanoTime(row.summary.started_at),
      finished_at: nanoTime(row.summary.ended_at ?? row.summary.started_at),
      end_reason: 'peer_closed',
      limits_hit: 0,
      storage_failures: 0,
      recording_truncated: false,
      seal: {
        status: 'valid_unpinned',
        algorithm: 'ed25519',
        key_id: 'recorder-key-1',
        public_key: sha256Hex(utf8(`${ctx.seed}:recorder-key`)),
      },
      chain: row.summary.decoy_id
        ? {
            decoy_id: row.summary.decoy_id,
            sequence,
            prev_manifest_sha256: sequence === 0 ? null : sha256Hex(utf8(`${id}:prev-manifest`)),
            previous_held: sequence === 0 ? null : true,
            previous_links: sequence === 0 ? null : true,
          }
        : null,
      // The bytes served for it are an illustrative classic pcap.
      artifacts: [
        {
          name: 'wire.pcapng',
          kind: 'packet_capture',
          media_type: 'application/x-pcapng',
          sha256: pcapDigestOf(manifest),
          size: 4_096,
          held: true,
          truncated: false,
          ...(withheld ? { withheld: 'credential_session' as const } : {}),
        },
      ],
      artifacts_truncated: false,
    },
  };
}

function hashOf(text: string): number {
  let h = 0;
  for (let i = 0; i < text.length; i++) h = (Math.imul(h, 31) + text.charCodeAt(i)) | 0;
  return h;
}

/** Lab evidence: for an HTTP session, one completed replay of its first request. */
function labOf(
  ctx: MockContext,
  row: MockSession,
  frames: readonly S.ReplayFrame[],
): S.SessionLabEvidence {
  const id = row.summary.id;
  const answer = frames.find((f) => f.kind === 'http' && f.direction === 'server_to_client');
  if (!answer || !answer.transaction)
    return {
      session: id,
      encoding: 'base64',
      replays: [],
      references: [],
      references_truncated: false,
    };
  const decoy = fromBase64(answer.data_b64) ?? new Uint8Array();
  const text = new TextDecoder().decode(decoy);
  // The unpatched reference answers the same with another server header; the patched one refuses.
  const unpatched = utf8(text.replace(/^Server: .*$/im, 'Server: reference-unpatched'));
  const patched = utf8('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
  const replay = typedId(ctx.rng(`lab:${id}`), 'lrp');
  const captured = iso(Math.min(ctx.now, Date.parse(row.summary.started_at) + DAY));
  const ref = (
    reference: string,
    bytes: Uint8Array,
    comparison: S.LabComparison,
    isPatched: boolean,
    differences: string[],
  ): S.ReferenceResponse => ({
    transaction: answer.transaction ?? '',
    reference,
    patched: isPatched,
    lab_replay: replay,
    captured_at: captured,
    comparison,
    differences,
    decoy_response_sha256: answer.sha256,
    data_b64: toBase64(bytes.subarray(0, 65536)),
    length: bytes.length,
    media_type: 'message/http',
    sha256: sha256Hex(bytes),
    truncated: bytes.length > 65536,
  });
  const references = [
    ref('ref-unpatched', unpatched, 'different', false, ['header Server']),
    ref('ref-patched', patched, 'different', true, ['status line', 'body']),
  ];
  return {
    session: id,
    encoding: 'base64',
    references_truncated: false,
    references,
    replays: [
      {
        id: replay,
        status: 'completed',
        requested_by: 'analyst-1',
        requested_at: captured,
        started_at: captured,
        completed_at: captured,
        references: ['ref-unpatched', 'ref-patched'],
        reference_misbehaved: false,
        detail: 'illustrative replay of the first request',
        worker: { id: typedId(ctx.rng(`lab-worker:${id}`), 'lbw'), name: 'lab-bench-1.example' },
        provenance: {
          reference: 'ref-unpatched',
          image: 'registry.example/reference/http',
          image_digest: `sha256:${sha256Hex(utf8('illustrative reference image'))}`,
          capture_ids: ['capture-http-1'],
          corpora: [],
        },
        transactions: references.map((r) => ({
          transaction: r.transaction,
          reference: r.reference,
          comparison: r.comparison ?? 'different',
          reference_response_sha256: r.sha256,
          detail: r.patched ? 'refused by the patched reference' : 'same status and body',
        })),
      },
    ],
  };
}

/** Search over the world's sessions: summary fields, `event.*` facets and free text. */
function sessionSpec(): ListSpec<S.SessionSummary> & {
  rowOf: (s: S.SessionSummary) => MockSession | undefined;
} {
  const rows = new WeakMap<S.SessionSummary, MockSession>();
  const facet = (s: S.SessionSummary) => rows.get(s)?.facets;
  return {
    catalog: SESSION_CATALOG,
    rowOf: (s) => rows.get(s),
    fields: {
      id: (s) => s.id,
      started_at: (s) => s.started_at,
      ended_at: (s) => s.ended_at,
      decoy: (s) => s.decoy_id,
      sensor: (s) => s.sensor_id,
      'source.ip': (s) => s.source_ip,
      'destination.port': (s) => s.destination_port,
      protocol: (s) => s.protocol,
      profile: (s) => s.profile,
      transactions: (s) => s.transaction_count,
      response_source: (s) => s.response_sources ?? [],
      stage: (s) => s.max_stage,
      vuln: (s) => s.vulns ?? [],
      source_class: (s) => s.source_class,
      actor: (s) => s.actor_id,
      severity: (s) => s.severity,
      credentials: (s) => s.credential_count,
      'event.event.dataset': (s) => facet(s)?.datasets ?? [],
      'event.url.original': (s) => facet(s)?.urls ?? [],
      'event.user_agent.original': (s) => facet(s)?.userAgents ?? [],
      'event.http.request.method': (s) => facet(s)?.methods ?? [],
      'event.http.response.status_code': (s) => facet(s)?.statuses ?? [],
      'event.rshoney.credential.principal': (s) => facet(s)?.principals ?? [],
      'event.process.command_line': (s) => facet(s)?.commands ?? [],
      'event.file.name': (s) => facet(s)?.fileNames ?? [],
      'event.source.as.number': (s) => facet(s)?.asn,
      'event.source.geo.country_iso_code': (s) => facet(s)?.country,
      'event.rshoney.decoy.exposure': (s) => rows.get(s)?.exposure,
      'event.rshoney.response.fidelity': (s) => facet(s)?.fidelities ?? [],
    },
    freeText: (s) => {
      const fc = facet(s);
      return fc ? [...fc.urls, ...fc.userAgents, ...fc.commands] : [];
    },
    id: (s) => s.id,
    // Registered by the factory below.
    register: (m: MockSession) => rows.set(m.summary, m),
  } as ListSpec<S.SessionSummary> & {
    rowOf: (s: S.SessionSummary) => MockSession | undefined;
    register: (m: MockSession) => void;
  };
}

interface SavedRecord {
  view: S.SavedSearchView;
}

function savedSearches(ctx: MockContext) {
  const store = new Map<string, SavedRecord>();
  const rng = ctx.rng('saved-searches');
  const put = (
    spec: S.SavedSearch,
    owner: string,
    created: number,
    revision: number,
    id?: string,
  ) => {
    const sid = id ?? spec.id ?? typedId(rng, 'svs');
    const prev = store.get(sid)?.view.meta;
    const view: S.SavedSearchView = {
      id: sid,
      spec: { ...spec, id: sid, shared: spec.shared ?? false, sort: spec.sort ?? null },
      meta: {
        created_at: prev?.created_at ?? iso(created),
        created_by: prev?.created_by ?? owner,
        updated_at: iso(ctx.now),
        updated_by: owner,
        revision,
        etag: etagFor(sid, revision),
      },
    };
    store.set(sid, { view });
    return view;
  };
  put(
    {
      name: 'Exploit attempts on products we run',
      operation_id: 'searchSessions',
      q: 'severity:high OR severity:critical',
      shared: true,
    },
    'dev-soc-lead',
    ctx.now - 20 * DAY,
    1,
  );
  put(
    {
      name: 'Internal decoys',
      operation_id: 'searchSessions',
      q: 'event.rshoney.decoy.exposure:internal',
      shared: true,
    },
    'dev-soc-lead',
    ctx.now - 12 * DAY,
    1,
  );
  const visible = (p: MockPrincipal | null) =>
    [...store.values()]
      .map((r) => r.view)
      .filter((v) => v.spec.shared || v.meta.created_by === p?.id);
  const owned = (id: string, p: MockPrincipal | null) => {
    const rec = store.get(id);
    if (!rec || !(rec.view.spec.shared || rec.view.meta.created_by === p?.id))
      problem('not_found', 'no such saved search');
    if (rec.view.meta.created_by !== p?.id)
      problem('not_owner', 'only its owner can change a saved search');
    return rec.view;
  };
  return { store, put, visible, owned };
}

const SAVED_SPEC: ListSpec<S.SavedSearchView> = {
  catalog: SAVED_SEARCH_CATALOG,
  fields: {
    id: (v) => v.id,
    name: (v) => v.spec.name,
    operation_id: (v) => v.spec.operation_id,
    shared: (v) => v.spec.shared ?? false,
    owner: (v) => v.meta.created_by,
    updated_at: (v) => v.meta.updated_at,
  },
  freeText: (v) => [v.spec.name, v.spec.q],
  id: (v) => v.id,
};

/** Actions the API refuses on protected or own ranges (illustrative guard rail). */
const PROTECTED = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/;

export default defineMock((ctx) => {
  const spec = sessionSpec() as ReturnType<typeof sessionSpec> & {
    register: (m: MockSession) => void;
  };
  for (const s of ctx.world.sessions) spec.register(s);
  const summaries = ctx.world.sessions.map((s) => s.summary);
  const saved = savedSearches(ctx);
  const actions = ctx.rng('session-actions');

  return {
    catalogs: { searchSessions: SESSION_CATALOG, listSavedSearches: SAVED_SEARCH_CATALOG },
    handlers: {
      searchSessions: (req) => listPage(req, summaries, spec),

      getSession: (req) => {
        const m = ctx.world.material(req.path.id);
        if (!m) problem('not_found', 'no such session');
        return { status: 200, body: m.detail };
      },

      getSessionReplay: (req) => {
        const m = ctx.world.material(req.path.id);
        if (!m) problem('not_found', 'no such session');
        const kind = req.query.kind ?? null;
        const all = m.frames
          .filter((f) => kind === null || f.kind === kind)
          .map((f, index) => ({ ...f, index }));
        const from = req.query.from ?? 0;
        const limit = req.query.limit ?? 100;
        if (limit < 1 || limit > 500)
          problem('invalid_parameter', 'limit: between 1 and 500', {
            errors: [{ location: 'query', field: 'limit', message: 'between 1 and 500' }],
          });
        const frames = all.slice(from, from + limit);
        return {
          status: 200,
          body: {
            session: req.path.id,
            kind,
            encoding: 'base64',
            frames,
            next_from: from + limit < all.length ? from + limit : null,
          },
        };
      },

      // One handler for every object (recordings, and what other modules register).
      downloadObject: (req, ctx) => {
        const owner = ctx.world.pcapOwner(req.path.sha256);
        const row = owner ? ctx.world.session(owner) : undefined;
        if (row && captureWithheld(ctx, req.principal, row))
          problem('grant_required', 'withheld: a capture of a session that holds a credential');
        return serveObject(req, ctx);
      },

      getSessionCustody: (req) => {
        const row = ctx.world.session(req.path.id);
        const m = ctx.world.material(req.path.id);
        if (!row || !m) problem('not_found', 'no such session');
        const withheld = captureWithheld(ctx, req.principal, row);
        return { status: 200, body: custodyOf(ctx, row, m.detail, withheld) };
      },

      getSessionLabEvidence: (req) => {
        const row = ctx.world.session(req.path.id);
        const m = ctx.world.material(req.path.id);
        if (!row || !m) problem('not_found', 'no such session');
        return { status: 200, body: labOf(ctx, row, m.frames) };
      },

      buildHuntQuery: (req) => {
        const q = req.query;
        const named = [q.session, q.artifact, q.directory_match].filter((v) => !!v);
        if (named.length !== 1)
          problem('invalid_parameter', 'name exactly one of session, artifact, directory_match');
        const to = q.to ? Date.parse(q.to) : ctx.now;
        const subject: S.HuntSubject = q.session
          ? { kind: 'session', id: q.session }
          : q.artifact
            ? { kind: 'artifact', id: q.artifact }
            : { kind: 'directory_match', id: q.directory_match ?? '' };
        const row = q.session ? ctx.world.session(q.session) : undefined;
        const start = row ? Date.parse(row.summary.started_at) : to - 30 * DAY;
        const from = q.from ? Date.parse(q.from) : start - 30 * DAY;
        const indicators: S.HuntIndicators = {
          sources: row?.summary.source_ip ? [row.summary.source_ip] : [],
          accounts: [],
          destination_addresses: [],
          destination_domains: [],
          urls: [],
          hashes: q.artifact ? [q.artifact] : [],
        };
        const title = `Hunt for ${subject.kind.replace('_', ' ')} ${subject.id}`;
        const h = buildHunt({
          title,
          sources: indicators.sources,
          hashes: indicators.hashes,
          from,
          to,
        });
        return {
          status: 200,
          body: {
            subject,
            title,
            from: iso(from),
            to: iso(to),
            indicators,
            kql: h.kql,
            lucene: h.lucene,
            values: h.values,
            count: h.count,
            omitted: h.omitted,
          },
        };
      },

      runSessionAction: (req) => {
        const row = ctx.world.session(req.path.id);
        if (!row) problem('not_found', 'no such session');
        const body = req.body;
        const action = req.path.action;
        const needs: Record<S.SessionAction, S.Permission[]> = {
          replay_in_lab: ['deception.manage', 'cases.write'],
          draft_rule: ['detection.write'],
          open_case: ['cases.write'],
          block_source: ['feeds.publish'],
          watch: ['data.read'],
          end_session: ['killswitch.trigger'],
          hand_over_to_twin: ['deception.manage'],
        };
        const who = req.principal ? whoAmIFor(req.principal, ctx.now) : null;
        const holds = (p: S.Permission) => decidePermission(who, p, ctx.now).allowed;
        const required = needs[action];
        if (!required.some(holds))
          problem('forbidden', `this action needs ${required.join(' or ')}`, {
            requiredPermission: required[0],
          });
        const reasonNeeded =
          action === 'block_source' || action === 'end_session' || action === 'hand_over_to_twin';
        const reason = body.reason?.trim() ?? '';
        if ((body.reason ?? '').length > 500)
          problem('validation_failed', 'the reason is too long', {
            errors: [{ location: 'body', field: 'reason', message: 'at most 500 characters' }],
          });
        if (reasonNeeded && reason.length === 0)
          problem('validation_failed', 'a reason is required', {
            errors: [
              {
                location: 'body',
                field: 'reason',
                message: 'required for this action (1–500 characters)',
              },
            ],
          });
        const base: S.SessionActionResult = { action, status: 'queued', session: row.summary.id };
        switch (action) {
          case 'block_source': {
            const ip = row.summary.source_ip ?? '';
            if (PROTECTED.test(ip))
              problem('policy_violation', 'protected_range: this address is never blocked');
            return {
              status: 202,
              body: {
                ...base,
                status: 'done',
                feed_entry: {
                  id: typedId(actions, 'fde'),
                  address: ip,
                  reason,
                  added_by: req.principal?.id ?? 'unknown',
                  first_seen: iso(ctx.now),
                  last_seen: iso(ctx.now),
                  expires_at: iso(ctx.now + (body.ttl_seconds ?? 7 * 86_400) * 1000),
                  sessions: [row.summary.id],
                  stage: row.summary.max_stage ?? 'check',
                },
              },
            };
          }
          case 'open_case':
            return {
              status: 202,
              body: { ...base, status: 'done', case_id: typedId(actions, 'cas') },
            };
          case 'draft_rule':
            return { status: 202, body: { ...base, draft: typedId(actions, 'rdr') } };
          case 'watch':
            return { status: 202, body: { ...base, status: 'done', pin: typedId(actions, 'pin') } };
          case 'replay_in_lab':
            return {
              status: 202,
              body: {
                ...base,
                lab_replay: typedId(actions, 'lrp'),
                lab: { worker_last_seen: iso(ctx.now - 2 * 60_000) },
              },
            };
          case 'end_session': {
            if (!ctx.endSession) problem('not_configured', 'no kill switches on this server');
            const k = ctx.endSession(row.summary.id, reason, req.principal?.id ?? 'unknown');
            if (k.publication_error)
              problem(
                'unavailable',
                `kill switch ${k.id} is recorded, but the kill list could not be published: ${k.publication_error}`,
              );
            return { status: 202, body: { ...base, command: k.id } };
          }
          default:
            return { status: 202, body: { ...base, command: `cmd-${actions.id(12)}` } };
        }
      },

      listSavedSearches: (req) => listPage(req, saved.visible(req.principal), SAVED_SPEC),
      getSavedSearch: (req) => {
        const view = saved.visible(req.principal).find((v) => v.id === req.path.id);
        if (!view) problem('not_found', 'no such saved search');
        return { status: 200, body: view, etag: view.meta.etag };
      },
      createSavedSearch: (req) => {
        const body = req.body;
        if (body.name.trim() === '')
          problem('validation_failed', 'a name is required', {
            errors: [{ location: 'body', field: 'name', message: 'must not be empty' }],
          });
        if (
          saved
            .visible(req.principal)
            .some((v) => v.spec.name === body.name && v.meta.created_by === req.principal?.id)
        )
          problem('already_exists', 'you already have a saved search with this name');
        const view = saved.put(body, req.principal?.id ?? 'unknown', ctx.now, 1);
        return { status: 201, body: view, etag: view.meta.etag };
      },
      replaceSavedSearch: (req) => {
        const current = saved.owned(req.path.id, req.principal);
        checkIfMatch(req, current.meta.etag);
        const view = saved.put(
          req.body,
          req.principal?.id ?? 'unknown',
          ctx.now,
          current.meta.revision + 1,
          current.id,
        );
        return { status: 200, body: view, etag: view.meta.etag };
      },
      deleteSavedSearch: (req) => {
        const current = saved.owned(req.path.id, req.principal);
        checkIfMatch(req, current.meta.etag);
        saved.store.delete(current.id);
        return { status: 204, body: undefined };
      },
    },
  };
});
