/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `honeytokens` API module (crates/rsh-api/src/modules/honeytokens): tokens, their
 * placements and trips, the path graph, creation (the value shown once), edits with If-Match
 * and the audited reveal. Validation follows the API's handlers (lengths, control characters,
 * tags, descriptor and kind, expiry in the future, at most 100 placements). The value appears in
 * the creation answer and the reveal only.
 */

import {
  checkIfMatch,
  defineMock,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
} from '@/api/mock/kit';
import type * as S from '@/api/schemas';
import { TOKEN_CATALOG, TOKEN_KINDS, TRIP_CATALOG } from './catalog';
import {
  CLASS_OF,
  descriptorOf,
  graphOf,
  honeytokensState,
  mintValue,
  newRecord,
  tokenEtag,
  tokenView,
} from './fixtures';

const MAX_PLACEMENTS_AT_CREATION = 100;
const MAX_DETAIL_PLACEMENTS = 200;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

function invalid(field: string, message: string): never {
  problem('validation_failed', message, { errors: [{ location: 'body', field, message }] });
}

function checkText(field: string, value: string, min: number, max: number): void {
  const n = [...value.trim()].length;
  if (n < min || [...value].length > max || CONTROL.test(value))
    invalid(field, `${min} to ${max} characters, no control characters`);
}

function optional(field: string, v: string | null | undefined, max: number): string | null {
  if (v === null || v === undefined || v.trim() === '') return null;
  checkText(field, v, 1, max);
  return v.trim();
}

function checkTags(tags: readonly string[]): string[] {
  if (tags.length > 32) invalid('tags', 'at most 32 tags');
  const out: string[] = [];
  for (const t of tags) {
    checkText('tags', t, 1, 64);
    const v = t.trim();
    if (!out.includes(v)) out.push(v);
  }
  return out;
}

const TOKEN_SPEC: ListSpec<S.HoneytokenView> = {
  catalog: TOKEN_CATALOG,
  fields: {
    id: (t) => t.id,
    name: (t) => t.name,
    kind: (t) => t.kind,
    descriptor: (t) => t.descriptor,
    class: (t) => t.class,
    state: (t) => t.state,
    campaign: (t) => t.campaign ?? null,
    tag: (t) => t.tags ?? [],
    username: (t) => t.username ?? null,
    value_hash: (t) => t.value_hash,
    decoy: (t) => t.decoys ?? [],
    created_by: (t) => t.created_by,
    created_at: (t) => t.created_at,
    updated_at: (t) => t.updated_at,
    expires_at: (t) => t.expires_at ?? null,
  },
  freeText: (t) => [t.name, t.description ?? '', t.campaign ?? ''],
  id: (t) => t.id,
};

const TRIP_SPEC: ListSpec<S.TokenTrip> = {
  catalog: TRIP_CATALOG,
  fields: {
    id: (t) => t.id,
    token: (t) => t.token_id,
    kind: (t) => t.kind,
    at: (t) => t.at,
    observed_on: (t) => t.observed_on,
    observed_system: (t) => t.observed_system,
    trip_source: (t) => t.trip_source,
    method: (t) => t.method,
    key_standing: (t) => t.key_standing ?? null,
    placement: (t) => t.placement_id ?? null,
    session: (t) => t.session_id ?? null,
    decoy: (t) => t.decoy_id ?? null,
    'source.ip': (t) => t.source_ip ?? null,
    transformation: (t) => t.transformations ?? [],
    alert: (t) => t.alert_id ?? null,
  },
  freeText: (t) => [t.observed_system, t.context ?? ''],
  id: (t) => t.id,
};

export default defineMock((ctx) => {
  const state = honeytokensState(ctx);
  const rng = ctx.rng('honeytokens-actions');
  let clock = ctx.now;
  const tick = () => (clock += 1000);
  const found = (id: string) => {
    const rec = state.tokens.get(id);
    if (!rec) problem('not_found', 'no such honeytoken');
    return rec;
  };
  const who = (p: { id: string } | null) => p?.id ?? 'anonymous';

  return {
    catalogs: { listHoneytokens: TOKEN_CATALOG, listTokenTrips: TRIP_CATALOG },
    handlers: {
      listHoneytokens: (req) =>
        listPage(req, [...state.tokens.values()].map(tokenView), TOKEN_SPEC),

      listTokenDescriptors: () => ({
        status: 200,
        body: TOKEN_KINDS.map((kind) => ({
          id: descriptorOf(kind),
          kind,
          class: CLASS_OF[kind],
          default: true,
        })),
      }),

      createHoneytoken: (req) => {
        const b = req.body;
        checkText('name', b.name, 1, 200);
        const description = optional('description', b.description, 2000);
        const campaign = optional('campaign', b.campaign, 200);
        const tags = checkTags(b.tags ?? []);
        if (b.descriptor !== null && b.descriptor !== undefined) {
          checkText('descriptor', b.descriptor, 1, 128);
          if (b.descriptor !== descriptorOf(b.kind)) {
            const known = TOKEN_KINDS.some((k) => descriptorOf(k) === b.descriptor);
            invalid(
              'descriptor',
              known ? 'the descriptor mints another kind of token' : 'unknown descriptor',
            );
          }
        }
        const expires = b.expires_at ? Date.parse(b.expires_at) : null;
        if (expires !== null && expires <= ctx.now) invalid('expires_at', 'must be in the future');
        const placements = b.placements ?? [];
        if (placements.length > MAX_PLACEMENTS_AT_CREATION)
          invalid('placements', `at most ${MAX_PLACEMENTS_AT_CREATION} placements`);
        for (const p of placements) checkText('placements.location', p.location, 1, 1024);
        const at = tick();
        const id = typedId(rng, 'tok');
        const rec = newRecord({
          id,
          kind: b.kind,
          name: b.name.trim(),
          description,
          campaign,
          tags,
          expiresAt: expires,
          createdAt: at,
          createdBy: who(req.principal),
          minted: mintValue(rng, b.kind),
          minterPlacement: state.tokens.size + 1,
          placements: placements.map((p) => ({
            id: typedId(rng, 'plc'),
            decoy_id: p.decoy_id ?? null,
            location: p.location.trim(),
            method: 'planted',
            planted_at: iso(at),
            session_id: null,
            source_ip: null,
          })),
        });
        state.tokens.set(id, rec);
        const view = tokenView(rec);
        return {
          status: 201,
          body: { ...view, placements: rec.placements, value: rec.value },
          etag: view.etag,
        };
      },

      getHoneytoken: (req) => {
        const rec = found(req.path.id);
        const trips = state.trips.filter((t) => t.token_id === rec.view.id);
        const last =
          trips
            .map((t) => t.at)
            .sort()
            .at(-1) ?? null;
        const view = tokenView(rec);
        return {
          status: 200,
          body: {
            ...view,
            placements: rec.placements.slice(0, MAX_DETAIL_PLACEMENTS),
            placements_truncated: rec.placements.length > MAX_DETAIL_PLACEMENTS,
            trip_count: trips.length,
            last_trip_at: last,
          },
          etag: view.etag,
        };
      },

      updateHoneytoken: (req) => {
        const b = req.body;
        if (
          b.name === undefined &&
          b.description === undefined &&
          b.campaign === undefined &&
          b.tags === undefined &&
          (b.state === undefined || b.state === null)
        )
          invalid('', 'give at least one field to change');
        const rec = found(req.path.id);
        checkIfMatch(req, tokenEtag(rec.view.id, rec.view.revision));
        const next = { ...rec.view };
        if (b.name !== null && b.name !== undefined) {
          checkText('name', b.name, 1, 200);
          next.name = b.name.trim();
        }
        if (b.description !== undefined)
          next.description = optional('description', b.description, 2000);
        if (b.campaign !== undefined) next.campaign = optional('campaign', b.campaign, 200);
        if (b.tags !== null && b.tags !== undefined) next.tags = checkTags(b.tags);
        if (b.state) next.state = b.state;
        next.revision = rec.view.revision + 1;
        next.updated_at = iso(tick());
        next.updated_by = who(req.principal);
        rec.view = next;
        const view = tokenView(rec);
        return { status: 200, body: view, etag: view.etag };
      },

      listTokenTrips: (req) => listPage(req, state.trips, TRIP_SPEC),

      getHoneytokenGraph: (req) => ({
        status: 200,
        body: graphOf(found(req.path.id), state.trips),
      }),

      revealHoneytokenValue: (req) => {
        checkText('reason', req.body.reason, 3, 500);
        const rec = found(req.path.id);
        return {
          status: 200,
          body: { id: rec.view.id, value: rec.value, username: rec.view.username ?? null },
        };
      },
    },
  };
});
