/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `sessions` API module over the shared world: search with the filter grammar,
 * session detail, replay frames, evidence download (recordings only, captured content refused
 * as the API refuses it), session actions (202) and saved searches with entity tags.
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
import type { MockSession } from '@/api/mock/world';
import type * as S from '@/api/schemas';
import { SAVED_SEARCH_CATALOG, SESSION_CATALOG } from './catalog';

const DAY = 86_400_000;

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
        const limit = Math.min(req.query.limit || 200, 1000);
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

      downloadObject: (req) => {
        const sha = req.path.sha256;
        const recording = ctx.world.recording(sha);
        if (recording)
          return {
            file: new Blob([recording as Uint8Array<ArrayBuffer>]),
            contentType: 'application/octet-stream',
          };
        for (const s of ctx.world.sessions.slice(0, 200)) {
          const m = ctx.world.material(s.summary.id);
          if (m?.detail.links.some((l) => l.sha256 === sha && l.kind !== 'capture'))
            problem(
              'policy_violation',
              'captured content is never served raw: read it in the session replay, or request an encrypted archive',
            );
        }
        problem('not_found', 'no such object');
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
            return { status: 202, body: { ...base, lab_replay: typedId(actions, 'lrp') } };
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
