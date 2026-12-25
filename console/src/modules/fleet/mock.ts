/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `fleet` API module over the store of `mockStore.ts`. It reproduces the refusals
 * the pages depend on, as the Rust handlers decide them (crates/rsh-api/src/modules/fleet):
 * lifecycle transitions the state machine refuses (`policy_violation`), activation under an
 * engaged kill switch (`conflict`), `approval_required` for any change that widens a decoy to
 * the internet or touches egress, twin policy or recorded approvals, stale `If-Match` (412),
 * `in_use` deletions, immutable profile bundles, and the desired-state validation before a
 * publication. Rotation, kill switches and template activation republish the desired state.
 *
 * `pullDesiredState` and `pullKillSwitches` are called by nodes only: the mock transport has no
 * node principal (every caller is a person, refused before any handler), so their handlers are
 * built here (`nodeDocuments`) but not registered.
 */

import { decidePermission } from '@/api/access';
import {
  checkIfMatch,
  defineMock,
  iso,
  listPage,
  problem,
  typedId,
  type ListSpec,
  type MockPrincipal,
} from '@/api/mock/kit';
import { whoAmIFor } from '@/api/mock/mockTransport';
import type * as S from '@/api/schemas';
import {
  DECOY_CATALOG,
  FARM_NODE_CATALOG,
  KILL_SWITCH_CATALOG,
  NODE_CREDENTIAL_CATALOG,
  PERSONA_CATALOG,
  PROFILE_VERSION_CATALOG,
  SENSOR_CATALOG,
  TEMPLATE_CATALOG,
  TWIN_POOL_CATALOG,
  HONEYPOT_TAG_CATALOG,
} from './catalog';
import {
  assemble,
  createFleetStore,
  troubleNodes,
  validateState,
  type FleetStore,
  type Table,
  type View,
} from './mockStore';
import {
  canTransition,
  isDeployedState,
  isExposedState,
  isInternetFacing,
  MAX_ROTATION_OVERLAP_SECONDS,
  ROTATION_OVERLAP_SECONDS,
} from './vocab';
import { nothingCovered, poll, served, switchHolds } from './killSwitchMock';
import { honeypotTagHandlers, rotationAdvice, standingTags, tagLabel } from './honeypotMock';
import { facesInternet, needsExposureApproval, publicAddress } from './addresses';

const DAY = 86_400_000;
/** Longest node credential lifetime (the API's default configuration is not published). */
export const NODE_CREDENTIAL_MAX_DAYS = 90;
export { MAX_ROTATION_OVERLAP_SECONDS, ROTATION_OVERLAP_SECONDS } from './vocab';

const NAME = /^[A-Za-z0-9._-]{1,64}$/;

/** What a publication fails with when the mocked server cannot sign (`MockFault`). */
const SIGNER_DOWN = 'the signer could not be reached';
/** The words of `state.rs` when 16 publications already wait. */
const QUEUE_FULL = 'too many publications are waiting; this change is published later';
/** After this long a content report no longer says what a node does now (`health.rs`). */
const CONTENT_STALE_SECONDS = 1200;

/** A change an engaged switch holds back (`holds.rs`). */
function refuse(why: string | null): void {
  if (why) problem('conflict', why);
}

function invalid(field: string, message: string): never {
  problem('validation_failed', message, { errors: [{ location: 'body', field, message }] });
}

function approvalRequired(kind: string, what: string): never {
  problem(
    'approval_required',
    `${what} needs a second approver: POST /api/v1/approvals with kind \`${kind}\``,
    { requiredPermission: kind === 'decoy.exposure' ? 'decoys.expose' : 'policy.change' },
  );
}

/** Stable JSON of a value with null and undefined fields dropped (comparisons of policies). */
function canonical(value: unknown): string {
  return JSON.stringify(value, (_k, v: unknown) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(v).sort()) {
        const x = (v as Record<string, unknown>)[k];
        if (x !== null && x !== undefined) out[k] = x;
      }
      return out;
    }
    return v;
  });
}

const DEFAULT_EGRESS: S.EgressPolicy = { mode: 'deny_all' };
const egressOf = (d: S.Decoy) => canonical(d.egress ?? DEFAULT_EGRESS);
const twinOf = (d: S.Decoy) => canonical(d.twin_policy?.enabled ? d.twin_policy : null);

function meta<T>(v: View<T>) {
  return v.meta;
}

const metaFields = <T>() => ({
  created_at: (v: View<T>) => meta(v).created_at,
  created_by: (v: View<T>) => meta(v).created_by,
  updated_at: (v: View<T>) => meta(v).updated_at,
  updated_by: (v: View<T>) => meta(v).updated_by,
});

const DECOY_SPEC: ListSpec<S.DecoyView> = {
  catalog: DECOY_CATALOG,
  fields: {
    id: (v) => v.spec.id,
    name: (v) => v.spec.name ?? null,
    persona: (v) => v.spec.persona,
    profile: (v) => v.spec.profiles.map((p) => p.profile),
    protocol: (v) => v.spec.profiles.flatMap((p) => p.surfaces.map((s) => s.protocol)),
    port: (v) => v.spec.profiles.flatMap((p) => p.surfaces.map((s) => s.port)),
    address: (v) => v.spec.addresses,
    sensor_group: (v) => v.spec.sensor_group,
    exposure: (v) => v.spec.exposure,
    lifecycle: (v) => v.spec.lifecycle,
    label: (v) => Object.values(v.spec.labels ?? {}),
    ...metaFields<S.Decoy>(),
  },
  freeText: (v) => [v.spec.name ?? '', v.spec.id],
  id: (v) => v.id,
};

const SENSOR_SPEC: ListSpec<S.SensorView> = {
  catalog: SENSOR_CATALOG,
  fields: {
    id: (v) => v.spec.id,
    name: (v) => v.spec.name,
    group: (v) => v.spec.group,
    provider: (v) => v.spec.provider ?? null,
    region: (v) => v.spec.region ?? null,
    address: (v) => v.spec.addresses,
    state: (v) => v.spec.state,
    ...metaFields<S.Sensor>(),
  },
  freeText: (v) => [v.spec.name],
  id: (v) => v.id,
};

const FARM_SPEC: ListSpec<S.FarmNodeView> = {
  catalog: FARM_NODE_CATALOG,
  fields: {
    name: (v) => v.spec.name,
    region: (v) => v.spec.region ?? null,
    max_sessions: (v) => v.spec.max_sessions,
    state: (v) => v.spec.state,
    ...metaFields<S.FarmNode>(),
  },
  freeText: (v) => [v.spec.name],
  id: (v) => v.id,
};

const POOL_SPEC: ListSpec<S.TwinPoolSpecView> = {
  catalog: TWIN_POOL_CATALOG,
  fields: {
    name: (v) => v.spec.name,
    image: (v) => v.spec.image,
    hypervisor: (v) => v.spec.hypervisor,
    profile: (v) => v.spec.profile ?? null,
    max_size: (v) => v.spec.max_size,
    dressed: (v) => v.spec.dressed ?? false,
    ...metaFields<S.TwinPoolSpec>(),
  },
  freeText: (v) => [v.spec.name],
  id: (v) => v.id,
};

const PERSONA_SPEC: ListSpec<S.PersonaView> = {
  catalog: PERSONA_CATALOG,
  fields: {
    id: (v) => v.id,
    persona: (v) => v.spec.persona,
    timezone: (v) => v.spec.timezone,
    ...metaFields<S.Persona>(),
  },
  freeText: (v) => [v.spec.persona],
  id: (v) => v.id,
};

const VERSION_SPEC: ListSpec<S.ProfileVersionView> = {
  catalog: PROFILE_VERSION_CATALOG,
  fields: {
    profile: (v) => v.spec.profile,
    channel: (v) => v.spec.channel,
    bundle_sha256: (v) => v.spec.bundle_sha256,
    signed_by: (v) => v.spec.signed_by ?? null,
    ...metaFields<S.ProfileVersion>(),
  },
  freeText: (v) => [v.spec.profile],
  id: (v) => v.id,
};

const CREDENTIAL_SPEC: ListSpec<S.NodeCredentialView> = {
  catalog: NODE_CREDENTIAL_CATALOG,
  fields: {
    id: (c) => c.id,
    node_kind: (c) => c.node.kind,
    sensor_id: (c) => (c.node.kind === 'sensor' ? c.node.sensor_id : null),
    farm_node: (c) => (c.node.kind === 'farm_node' ? c.node.name : null),
    created_at: (c) => c.created_at,
    expires_at: (c) => c.expires_at,
    revoked_at: (c) => c.revoked_at ?? null,
  },
  freeText: () => [],
  id: (c) => c.id,
};

const SWITCH_SPEC: ListSpec<S.KillSwitch> = {
  catalog: KILL_SWITCH_CATALOG,
  fields: {
    id: (k) => k.id,
    scope: (k) => k.scope,
    target: (k) => k.target ?? null,
    state: (k) => k.state,
    engaged_by: (k) => k.engaged_by,
    engaged_at: (k) => k.engaged_at,
    reason: (k) => k.reason,
  },
  freeText: (k) => [k.reason],
  id: (k) => k.id,
};

const TEMPLATE_SPEC: ListSpec<S.CampaignTemplate> = {
  catalog: TEMPLATE_CATALOG,
  fields: {
    name: (t) => t.name,
    profile: (t) => t.profile,
    exposure: (t) => t.exposure,
    sensor_group: (t) => t.placements.map((p) => p.sensor_group),
    duration_days: (t) => t.duration_days ?? null,
    description: (t) => t.description ?? '',
  },
  freeText: (t) => [t.name],
  id: (t) => t.name,
};

function found<T>(table: Table<T>, id: string, what: string): View<T> {
  const v = table.get(id);
  if (!v) problem('not_found', `no such ${what}`);
  return v;
}

/** The answer of a read or a change of a revisioned object. */
function ok<T>(v: View<T>) {
  return { status: 200 as const, body: v, etag: v.meta.etag };
}
function created<T>(v: View<T>) {
  return { status: 201 as const, body: v, etag: v.meta.etag };
}
const noContent = { status: 204 as const, body: undefined };

function holds(principal: MockPrincipal | null, p: S.Permission, now: number): boolean {
  return principal ? decidePermission(whoAmIFor(principal, now), p, now).allowed : false;
}

/** Signs the published state for one audience (illustrative signature, not Ed25519). */
function signedDocument(store: FleetStore, kind: string, payload: unknown): S.SignedDocument {
  const text = JSON.stringify(payload);
  let h = 0;
  for (let i = 0; i < text.length; i++) h = (h * 31 + text.charCodeAt(i)) >>> 0;
  return {
    key_id: store.publication?.keyId ?? 'fleet-signing-key-1',
    kind,
    payload: text,
    signature: h.toString(16).padStart(8, '0').repeat(16),
  };
}

/**
 * Node pulls (`pullDesiredState`, `pullKillSwitches`). Not registered: only farm nodes and
 * sensors call them, and the mock has no node principal.
 */
export function nodeDocuments(store: FleetStore) {
  return {
    desiredState: (audience: string): S.SignedDocument => {
      const pub = store.publication;
      if (!pub) problem('not_found', 'no published desired state');
      const group = audience.startsWith('group:') ? audience.slice(6) : null;
      const state: S.DesiredState = group
        ? {
            ...pub.state,
            decoys: (pub.state.decoys ?? []).filter((d) => d.sensor_group === group),
            sensors: (pub.state.sensors ?? []).filter((s) => s.group === group),
            farm_nodes: [],
            twin_pools: [],
          }
        : pub.state;
      return signedDocument(store, 'rshoney.desired-state.v1', state);
    },
    killSwitches: (): S.SignedDocument =>
      signedDocument(store, 'rshoney.kill-switches.v1', {
        switches: [...store.killSwitches.values()].filter((k) => k.state === 'engaged'),
      }),
  };
}

/** The server's sentences for a desired state a node does not take (`desired_state_reason`). */
const DESIRED_STATE_REASON: Readonly<Record<S.DocumentFailure, string>> = {
  wrong_node:
    "refuses the desired state (wrong_node): it names another node. Set node.name in the node's configuration to this node's name and restart it",
  unnamed:
    'refuses the desired state (unnamed): it names no node and an earlier one did. Check that desired_state.url is this control plane, at this version or later',
  bad_signature:
    "refuses the desired state (bad_signature): no key under desired_state.trusted_keys verifies it. Add the control plane's signing key and restart the node",
  unreadable:
    "refuses the desired state (unreadable): it cannot read it. Upgrade the node to the control plane's version",
  outdated:
    'refuses the desired state (outdated): it is older than the one it applied. After a restore of the control plane, publish past what the nodes have',
  too_large: 'refuses the desired state (too_large): raise desired_state.max_document_bytes',
  not_stored:
    'could not store the desired state (not_stored): a restart would not know it. Check the disk and the permissions of node.state_dir',
};

/** `kill_list_reason`: the two words of a node the health report repeats. */
const KILL_LIST_REASON: Readonly<Record<string, string>> = {
  refused:
    "refuses the kill list: check desired_state.trusted_keys, the clocks, and the node's log",
  unsaved:
    'could not store its kill list: a restart would not know it. Check the disk and the permissions of node.state_dir',
};

const UNBUILT_CATALOGUE =
  "its catalogue could not be built: it keeps the previous one. See the API's log; it is tried again";

export default defineMock((ctx) => {
  const store = createFleetStore(ctx);
  if (ctx.hasFault('node_trouble')) troubleNodes(store, ctx.now);
  const who = (p: MockPrincipal | null) => p?.id ?? 'unknown';

  // --- Desired state -----------------------------------------------------------------------

  const publish = (by: string): S.PublicationSummary => {
    const at = store.tick();
    const generation = (store.publication?.generation ?? 0) + 1;
    const groups = [...new Set(store.sensors.specs().map((s) => s.group))].sort();
    store.publication = {
      generation,
      issuedAt: at,
      issuedBy: by,
      keyId: store.publication?.keyId ?? 'fleet-signing-key-1',
      audiences: [
        'farm',
        ...groups.map((g) => `group:${g}`),
        ...new Set(store.leaving.map((l) => `leaving:${l.node}`)),
      ],
      state: assemble(store, generation, at),
    };
    return summary();
  };
  const summary = (): S.PublicationSummary => {
    const p = store.publication;
    if (!p) problem('not_found', 'no published desired state');
    return {
      generation: p.generation,
      issued_at: iso(p.issuedAt),
      issued_by: p.issuedBy,
      key_id: p.keyId,
      audiences: [...p.audiences],
      // Nodes that keep their previous catalogue: the publication goes out without it.
      ...(store.staleCatalogues.length > 0 ? { stale_catalogues: [...store.staleCatalogues] } : {}),
    };
  };
  /** Refuses (`policy_violation`) when the state would not validate with `decoys` applied. */
  const ensurePublishable = (decoys: S.Decoy[]) => {
    const state = assemble(store, 0, ctx.now);
    const ids = new Set(decoys.map((d) => d.id));
    state.decoys = [
      ...(state.decoys ?? []).filter((d) => !ids.has(d.id)),
      ...decoys.filter((d) => isDeployedState(d.lifecycle)),
    ];
    const findings = validateState(state);
    if (findings.length > 0)
      problem(
        'policy_violation',
        'the desired state would not validate after this change; nothing was changed',
        {
          errors: findings.slice(0, 200).map((f) => ({
            location: 'body' as const,
            field: f.path,
            message: `${f.code}: ${f.message}`,
          })),
        },
      );
  };

  const signerDown = () =>
    ctx.hasFault('publication')
      ? SIGNER_DOWN
      : ctx.hasFault('publication_queue')
        ? QUEUE_FULL
        : null;
  /** `publish` after a recorded change: a failure is reported, not raised. */
  const republish = (
    by: string,
  ): { publication?: S.PublicationSummary; publication_error?: string } => {
    const down = signerDown();
    return down ? { publication_error: down } : { publication: publish(by) };
  };
  /** Why the publication left this decoy out (`why_left_out`). */
  const leftOut = (id: string): string | null => {
    const state = store.publication?.state;
    const at = (state?.decoys ?? []).findIndex((d) => d.id === id);
    if (!state || at < 0) return null;
    const f = validateState(state).find(
      (x) => x.path.startsWith(`decoys.${at}.`) && x.code !== 'unknown_twin_pool',
    );
    return f ? `left out of the desired state: ${f.code}: ${f.message}` : null;
  };
  /** A decoy's record written, with the publication that carries it (`DecoyWritten`). */
  const decoyWritten = <R extends { body: { id: string } }>(
    res: R,
    published: boolean,
    by: string,
  ): R => {
    if (!published) return res;
    const p = republish(by);
    const why = p.publication_error ?? leftOut(res.body.id);
    return { ...res, body: { ...res.body, ...p, ...(why ? { publication_error: why } : {}) } };
  };
  /** A sensor write: the kill list is published first, then the desired state (`publish_sensors`). */
  const republishSensors = (by: string) => {
    const down = signerDown();
    return down
      ? { publication_error: `kill list: ${down}; ${down}` }
      : { publication: publish(by) };
  };

  // --- Decoys ------------------------------------------------------------------------------

  const checkReferences = (d: S.Decoy) => {
    if (!store.personas.get(d.persona)) invalid('persona', 'no such persona');
    d.profiles.forEach((b, i) => {
      const v = store.versions.get(b.profile);
      if (!v) invalid(`profiles.${i}.profile`, 'no such profile version');
      if (v.spec.channel === 'withdrawn')
        invalid(`profiles.${i}.profile`, 'this version is withdrawn');
    });
  };

  const validateDecoy = (d: S.Decoy) => {
    const errors: S.FieldProblem[] = [];
    if ((d.name ?? '').length > 200)
      errors.push({ location: 'body', field: 'name', message: 'at most 200 characters' });
    if (d.addresses.length > 256)
      errors.push({ location: 'body', field: 'addresses', message: 'at most 256 addresses' });
    if (Object.keys(d.labels ?? {}).length > 64)
      errors.push({ location: 'body', field: 'labels', message: 'at most 64 labels' });
    if (errors.length > 0) problem('validation_failed', errors[0]?.message, { errors });
  };

  // --- Generic resources -------------------------------------------------------------------

  const nameOk = (name: string) => {
    if (!NAME.test(name)) invalid('name', '1–64 characters of letters, digits, `.`, `_`, `-`');
  };

  const replaceIn = <T>(
    table: Table<T>,
    req: { path: { id: string }; ifMatch: string | null; principal: MockPrincipal | null },
    spec: T,
    key: string,
    what: string,
    check?: (next: T, old: T) => void,
  ) => {
    const cur = found(table, req.path.id, what);
    checkIfMatch(req, cur.meta.etag);
    if (key !== cur.id) invalid('id', 'the identifier cannot change');
    check?.(spec, cur.spec);
    return ok(table.put(cur.id, spec, who(req.principal), store.tick()));
  };

  const deleteIn = <T>(
    table: Table<T>,
    req: { path: { id: string }; ifMatch: string | null },
    what: string,
    inUse?: (id: string) => string | null,
  ) => {
    const cur = found(table, req.path.id, what);
    checkIfMatch(req, cur.meta.etag);
    const reason = inUse?.(cur.id);
    if (reason) problem('in_use', reason);
    table.delete(cur.id);
    return noContent;
  };

  const createIn = <T>(table: Table<T>, key: string, spec: T, by: string) => {
    if (table.get(key)) problem('already_exists', 'an object with this identity already exists');
    return created(table.put(key, spec, by, store.tick()));
  };

  // --- Health ------------------------------------------------------------------------------

  const HEALTH_POLICY: S.HealthPolicy = {
    min_sessions_for_share: 20,
    node_stale_after_minutes: 10,
    scanner_only_share_permille: 950,
    silent_after_hours: 24,
  };
  const BURN_RANK: Record<S.BurnStatus, number> = {
    burned: 0,
    suspected: 1,
    quiet: 2,
    ok: 3,
    not_exposed: 4,
  };
  const NODE_RANK: Record<S.NodeHealthStatus, number> = {
    down: 0,
    stale: 1,
    lagging: 2,
    unknown: 3,
    ok: 4,
  };

  const burnOf = (d: S.Decoy): { burn: S.BurnStatus; reasons: string[] } => {
    if (!isExposedState(d.lifecycle)) return { burn: 'not_exposed', reasons: [] };
    const t = store.decoyTelemetry.get(d.id);
    const reasons: string[] = [];
    if (d.lifecycle === 'burned') reasons.push('marked burned');
    const tags = standingTags(store, d.id).map(tagLabel);
    if (tags.length > 0) reasons.push(`tagged as a honeypot: ${tags.slice(0, 5).join(', ')}`);
    if (reasons.length > 0) return { burn: 'burned', reasons };
    if (t && t.sessions24h >= HEALTH_POLICY.min_sessions_for_share) {
      const share = Math.floor((Math.min(t.scanner24h, t.sessions24h) * 1000) / t.sessions24h);
      if (share >= HEALTH_POLICY.scanner_only_share_permille) {
        const r = [`scanner traffic only (${share}‰ of ${t.sessions24h} sessions)`];
        if (t.degraded24h > 0) r.push(`${t.degraded24h} degraded answers`);
        return { burn: 'suspected', reasons: r };
      }
    }
    const last = t?.lastSession ?? null;
    if (last === null || ctx.now - last >= HEALTH_POLICY.silent_after_hours * 3_600_000)
      return {
        burn: 'quiet',
        reasons: [`no session for ${HEALTH_POLICY.silent_after_hours} hours or more`],
      };
    return { burn: 'ok', reasons: [] };
  };

  const nodeStatus = (
    state: S.NodeState,
    key: string,
  ): { status: S.NodeHealthStatus; reasons: string[]; telemetry: S.NodeTelemetry | null } => {
    const t = store.nodeTelemetry.get(key);
    const telemetry: S.NodeTelemetry | null = t
      ? {
          active_sessions: t.active,
          applied_generation: t.applied,
          error: t.error,
          last_report_at: t.lastReport === null ? null : iso(t.lastReport),
        }
      : null;
    if (state === 'down') return { status: 'down', reasons: ['declared down'], telemetry };
    if (!t) return { status: 'unknown', reasons: ['no telemetry'], telemetry };
    if (t.error) return { status: 'down', reasons: [`error: ${t.error}`], telemetry };
    if (
      t.lastReport === null ||
      ctx.now - t.lastReport >= HEALTH_POLICY.node_stale_after_minutes * 60_000
    )
      return {
        status: 'stale',
        reasons: [`no report for ${HEALTH_POLICY.node_stale_after_minutes} minutes or more`],
        telemetry,
      };
    const g = store.publication?.generation;
    if (g !== undefined && (t.applied === null || t.applied < g))
      return {
        status: 'lagging',
        reasons: [`applied generation ${t.applied ?? 'none'} of ${g}`],
        telemetry,
      };
    return { status: 'ok', reasons: [], telemetry };
  };

  // --- Leaving (`leaving.rs`) --------------------------------------------------------------

  const credentialsOf = (name: string) =>
    [...store.credentials.values()]
      .map((c) => c.view)
      .filter((c) => c.node.kind === 'farm_node' && c.node.name === name);
  const live = (c: S.NodeCredentialView) => !c.revoked_at && ctx.now < Date.parse(c.expires_at);
  /** A removed node whose credential was used may still run until it says it stopped. */
  const startLeaving = (name: string, deleted: boolean, by: string) => {
    if (!credentialsOf(name).some((c) => c.last_used_at && live(c))) return;
    store.leaving = store.leaving.filter((l) => l.node !== name);
    const since = store.tick();
    // The audiences of the publication name the leaving node.
    store.leaving.push({ node: name, deleted, since, generation: null });
    const published = republish(by).publication;
    const entry = store.leaving.find((l) => l.node === name);
    if (entry) entry.generation = published?.generation ?? null;
  };
  /** What a leaving node is still awaited for, in the server's words (`waiting_for`). */
  const awaited = (name: string): string[] => {
    const l = store.leaving.find((x) => x.node === name);
    if (!l) return [];
    const out = [
      `leaving since ${iso(l.since)}: ${l.deleted ? 'deleted' : 'retired'}; its credential is revoked once it reports that it stopped`,
    ];
    const content = store.farmContent.get(name);
    const fresh = content && Date.parse(content.reported_at) >= l.since ? content : undefined;
    if (l.generation === null) out.push('the publication that stops it has not been made');
    else if (!fresh || (fresh.report.desired_generation ?? -1) < l.generation)
      out.push(`has not reported generation ${l.generation}`);
    const releases = content?.report.releases?.length ?? 0;
    if (releases > 0) out.push(`last reported ${releases} releases in use`);
    const kill = store.nodeReports.get(`farm_node:${name}`);
    if (!(kill && kill.reportedAt >= l.since && kill.status === 'applied'))
      out.push('has not reported its kill list as applied');
    const until = credentialsOf(name)
      .filter(live)
      .map((c) => c.expires_at)
      .sort()
      .at(-1);
    out.push(
      until
        ? `its credential is valid until ${until}: a node that never answers keeps it until then, unless it is revoked`
        : 'its credential is revoked or expired: it can no longer be told to stop. A machine that still runs keeps what it holds and stops everything a day after its last kill list',
    );
    return out;
  };

  /** A farm node's content report: how old it is, and what it adds to the health (`with_content`). */
  const withContent = (row: S.NodeHealth): S.NodeHealth => {
    const content = store.farmContent.get(row.id);
    if (!content) return row;
    const age = Math.max(0, Math.floor((ctx.now - Date.parse(content.reported_at)) / 1000));
    const report = content.report;
    const problems = report.problems ?? [];
    const reasons = [
      ...row.reasons,
      ...(report.desired_state_problems ?? []).map((w) => DESIRED_STATE_REASON[w]),
      ...problems.slice(0, 5).map((p) => `${p.kind} ${p.name}: ${p.code}`),
      ...(problems.length > 5 ? [`${problems.length} content problems`] : []),
      ...((report.failed?.length ?? 0) > 0
        ? [`${report.failed?.length ?? 0} decoys not built as published`]
        : []),
      ...(age >= CONTENT_STALE_SECONDS
        ? [`content report is ${Math.floor(age / 60)} minutes old`]
        : []),
    ];
    const status =
      reasons.length > row.reasons.length && (row.status === 'ok' || row.status === 'unknown')
        ? 'lagging'
        : row.status;
    return { ...row, status, reasons, content, content_age_seconds: age };
  };

  /**
   * What the server adds after the content: the node's word on its kill list while it says
   * something about now, a catalogue that could not be built, and an operator's choice that lifts
   * a protection (`health.rs`).
   */
  const withStanding = (row: S.NodeHealth, labels: Record<string, string>): S.NodeHealth => {
    const kill = store.nodeReports.get(`farm_node:${row.id}`);
    const fresh = kill && ctx.now - kill.reportedAt < CONTENT_STALE_SECONDS * 1000;
    const added = [
      ...(fresh && Object.hasOwn(KILL_LIST_REASON, kill.status)
        ? [KILL_LIST_REASON[kill.status] as string]
        : []),
      ...(store.staleCatalogues.includes(row.id) ? [UNBUILT_CATALOGUE] : []),
    ];
    const why = labels['rsh.development-releases'];
    const reasons = [
      ...row.reasons,
      ...added,
      ...(why === undefined ? [] : [`takes development releases: ${why.slice(0, 200)}`]),
    ];
    const status =
      added.length > 0 && (row.status === 'ok' || row.status === 'unknown')
        ? 'lagging'
        : row.status;
    return { ...row, status, reasons, ...(fresh ? { kill_list_status: kill.status } : {}) };
  };

  const leavingRows = (): S.NodeHealth[] =>
    store.leaving.map((l) => {
      const content = store.farmContent.get(l.node);
      const kill = store.nodeReports.get(`farm_node:${l.node}`);
      const heard = Math.max(content ? Date.parse(content.reported_at) : 0, kill?.reportedAt ?? 0);
      return {
        id: l.node,
        kind: 'farm_node',
        name: l.node,
        state: 'down',
        status:
          heard === 0 || ctx.now - heard >= HEALTH_POLICY.node_stale_after_minutes * 60_000
            ? 'stale'
            : 'lagging',
        reasons: awaited(l.node),
        telemetry: null,
        content: content ?? null,
        content_age_seconds: content
          ? Math.max(0, Math.floor((ctx.now - Date.parse(content.reported_at)) / 1000))
          : null,
        leaving: true,
        ...(kill && ctx.now - kill.reportedAt < CONTENT_STALE_SECONDS * 1000
          ? { kill_list_status: kill.status }
          : {}),
      };
    });

  const health = (): S.FleetHealth => {
    const decoys: S.DecoyBurnHealth[] = store.decoys
      .specs()
      .filter((d) => d.lifecycle !== 'retired')
      .map((d) => {
        const { burn, reasons } = burnOf(d);
        const t = store.decoyTelemetry.get(d.id);
        const standing = standingTags(store, d.id);
        const rotation = rotationAdvice(d, standing);
        return {
          id: d.id,
          name: d.name ?? null,
          burn,
          reasons,
          exposure: d.exposure,
          lifecycle: d.lifecycle,
          sensor_group: d.sensor_group,
          ...(rotation ? { rotation } : {}),
          telemetry: t
            ? {
                sessions_24h: t.sessions24h,
                scanner_sessions_24h: t.scanner24h,
                degraded_answers_24h: t.degraded24h,
                last_session_at: t.lastSession === null ? null : iso(t.lastSession),
                honeypot_tags: standing.map(tagLabel),
              }
            : null,
        };
      })
      .sort((a, b) => BURN_RANK[a.burn] - BURN_RANK[b.burn] || a.id.localeCompare(b.id));
    const nodes: S.NodeHealth[] = [
      ...store.sensors
        .specs()
        .filter((s) => s.state !== 'retired')
        .map((s): S.NodeHealth => {
          const n = nodeStatus(s.state, s.id);
          return {
            id: s.id,
            kind: 'sensor',
            name: s.name,
            group: s.group,
            state: s.state,
            status: n.status,
            reasons: n.reasons,
            telemetry: n.telemetry,
          };
        }),
      ...store.farmNodes
        .specs()
        .filter((f) => f.state !== 'retired')
        .map((f): S.NodeHealth => {
          const n = nodeStatus(f.state, f.name);
          const row = withContent({
            id: f.name,
            kind: 'farm_node',
            name: f.name,
            state: f.state,
            status: n.status,
            reasons: n.reasons,
            telemetry: n.telemetry,
          });
          return withStanding(row, f.labels ?? {});
        }),
      ...leavingRows(),
    ].sort((a, b) => NODE_RANK[a.status] - NODE_RANK[b.status] || a.id.localeCompare(b.id));
    const count = (b: S.BurnStatus) => decoys.filter((d) => d.burn === b).length;
    return {
      generated_at: iso(ctx.now),
      telemetry_at: iso(ctx.now - 60_000),
      published_generation: store.publication?.generation ?? null,
      policy: HEALTH_POLICY,
      decoys,
      nodes,
      truncated: false,
      totals: {
        decoys: decoys.length,
        exposed: decoys.filter((d) => isExposedState(d.lifecycle)).length,
        burned: count('burned'),
        suspected: count('suspected'),
        quiet: count('quiet'),
        nodes: nodes.length,
        nodes_degraded: nodes.filter((n) => n.status !== 'ok').length,
      },
    };
  };

  // --- Personas ----------------------------------------------------------------------------

  const redact = (v: View<S.Persona>, p: MockPrincipal | null): View<S.Persona> =>
    holds(p, 'deception.manage', ctx.now)
      ? v
      : {
          ...v,
          spec: {
            ...v.spec,
            accounts: (v.spec.accounts ?? []).map((a) =>
              a.password ? { ...a, password: '[redacted]' } : a,
            ),
          },
        };

  const checkPersona = (p: S.Persona): S.PersonaFinding[] => {
    const out: S.PersonaFinding[] = [];
    const install = Date.parse(p.install_date);
    const boot = Date.parse(p.last_boot);
    if (boot < install)
      out.push({
        code: 'boot_before_install',
        severity: 'error',
        path: 'last_boot',
        message: 'the last boot is before the installation',
      });
    if (install > ctx.now)
      out.push({
        code: 'install_in_future',
        severity: 'error',
        path: 'install_date',
        message: 'the installation date is in the future',
      });
    if (boot > ctx.now)
      out.push({
        code: 'boot_in_future',
        severity: 'error',
        path: 'last_boot',
        message: 'the last boot is in the future',
      });
    const release = p.os.release_date ? Date.parse(p.os.release_date) : null;
    if (release !== null && release > install)
      out.push({
        code: 'installed_before_release',
        severity: 'warning',
        path: 'os.release_date',
        message: 'the system was installed before this version was released',
      });
    if (p.host.netbios_name && p.host.netbios_name.length > 15)
      out.push({
        code: 'netbios_too_long',
        severity: 'error',
        path: 'host.netbios_name',
        message: 'NetBIOS names have at most 15 characters',
      });
    (p.certificates ?? []).forEach((c, i) => {
      if (c.self_signed && Date.parse(c.not_before) < install)
        out.push({
          code: 'certificate_before_install',
          severity: 'warning',
          path: `certificates.${i}.not_before`,
          message: 'a self-signed certificate is older than the installation',
        });
    });
    return out;
  };

  // --- Kill switches -----------------------------------------------------------------------

  const engage = (body: S.EngageKillSwitch, by: string): S.KillSwitch => {
    const reason = body.reason.trim();
    if (reason.length === 0 || reason.length > 1000)
      invalid('reason', 'give a reason of 1 to 1000 characters');
    const needsTarget = body.scope !== 'twin_farm' && body.scope !== 'global';
    const target = body.target?.trim() || null;
    if (needsTarget !== (target !== null))
      invalid('target', needsTarget ? 'required for this scope' : 'not allowed for this scope');
    if (target && target.length > 128) invalid('target', 'at most 128 characters');
    switch (body.scope) {
      case 'session':
        if (!/^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$/.test(target ?? ''))
          invalid('target', 'not a session identifier');
        break;
      // The API answers not_found, which engageKillSwitch does not declare: field errors here.
      case 'decoy':
        if (!store.decoys.get(target ?? '')) invalid('target', 'no such decoy');
        break;
      case 'sensor':
        if (!store.sensors.get(target ?? '')) invalid('target', 'no such sensor');
        break;
      case 'sensor_group':
        if (
          !store.sensors.specs().some((x) => x.group === target) &&
          !store.decoys.specs().some((x) => x.sensor_group === target)
        )
          invalid('target', 'no such sensor group');
        break;
    }
    const at = store.tick();
    const previous: S.PriorState[] = [];
    // What the switch changes in the records. Sensors of a group or of a global switch are not
    // rewritten: their authorisation is withdrawn by the published list.
    for (const v of store.decoys.values()) {
      const covered =
        body.scope === 'global' ||
        (body.scope === 'decoy' && v.id === target) ||
        (body.scope === 'sensor_group' && v.spec.sensor_group === target);
      if (!covered) continue;
      if (isExposedState(v.spec.lifecycle) || v.spec.lifecycle === 'approved') {
        previous.push({ object: `decoy:${v.id}`, state: v.spec.lifecycle });
        store.decoys.put(v.id, { ...v.spec, lifecycle: 'paused' }, by, at);
      }
    }
    const down = (s: S.NodeState) => s === 'active' || s === 'provisioning' || s === 'draining';
    for (const v of store.sensors.values()) {
      if (body.scope !== 'sensor' || v.id !== target || !down(v.spec.state)) continue;
      previous.push({ object: `sensor:${v.id}`, state: v.spec.state });
      store.sensors.put(v.id, { ...v.spec, state: 'down' }, by, at);
    }
    for (const v of store.farmNodes.values()) {
      if (body.scope !== 'global' || !down(v.spec.state)) continue;
      previous.push({ object: `farm_node:${v.id}`, state: v.spec.state });
      store.farmNodes.put(v.id, { ...v.spec, state: 'down' }, by, at);
    }
    store.killGeneration += 1;
    const k: S.KillSwitch = {
      id: typedId(store.rng, 'ksw'),
      scope: body.scope,
      target,
      reason,
      state: 'engaged',
      engaged_by: by,
      engaged_at: iso(at),
      affected: previous.map((p) => p.object),
      previous,
      kill_list_generation: store.killGeneration,
    };
    k.notice = nothingCovered(store, k);
    // Recorded all the same; the record says what could not be published.
    if (signerDown()) {
      k.kill_list_generation = null;
      k.publication_error = SIGNER_DOWN;
      k.desired_state_error = SIGNER_DOWN;
    }
    store.killSwitches.set(k.id, k);
    if (!signerDown()) publish(by);
    // Just published: no node has polled it yet.
    return served(store, k, ctx.now);
  };

  /** What ends a session (`sessions.end_session`): one switch per session, then refused. */
  ctx.endSession = (session, reason, by) => {
    const ending = [...store.killSwitches.values()].find(
      (k) => k.state === 'engaged' && k.scope === 'session' && k.target === session,
    );
    if (ending)
      problem('conflict', `the session is already being ended (kill switch ${ending.id})`);
    return engage({ scope: 'session', target: session, reason }, by);
  };

  /**
   * What executing `killswitch.release` does (`ReleaseExecutor`): the switch is released, what it
   * stopped is put back unless kept paused or held by another switch, and the change published.
   */
  ctx.executors.set('killswitch.release', (request, by) => {
    if (request.object_id === 'generation') {
      if (!signerDown()) publish(by);
      return;
    }
    const k = store.killSwitches.get(request.object_id);
    if (!k || k.state !== 'engaged') problem('approval_stale', 'the kill switch is not engaged');
    const asked = (request.change['keep_paused'] ?? {}) as S.KeepPaused;
    const keepAll = k.keep_paused?.all === true || asked.all === true;
    const kept = new Set([...(k.keep_paused?.decoys ?? []), ...(asked.decoys ?? [])]);
    const at = store.tick();
    const down = signerDown();
    if (!down) store.killGeneration += 1;
    const released: S.KillSwitch = {
      ...k,
      state: 'released',
      released_by: by,
      released_at: iso(at),
      release_approval: request.id,
      kill_list_generation: down ? null : store.killGeneration,
      publication_error: down,
      desired_state_error: down,
      notice: null,
      ...(keepAll || kept.size > 0
        ? { keep_paused: { ...(keepAll ? { all: true } : {}), decoys: [...kept] } }
        : {}),
    };
    // Released first: what another switch still holds stays stopped.
    store.killSwitches.set(k.id, released);
    for (const prior of k.previous ?? []) {
      const [kind = '', id = ''] = prior.object.split(/:(.*)/s);
      if (kind === 'decoy') {
        const v = store.decoys.get(id);
        if (!v || keepAll || kept.has(id) || switchHolds(store).stopsDecoy(v.spec)) continue;
        store.decoys.put(id, { ...v.spec, lifecycle: prior.state as S.LifecycleState }, by, at);
      } else {
        const state = prior.state as S.NodeState;
        const sensor = kind === 'sensor' ? store.sensors.get(id) : undefined;
        if (sensor) store.sensors.put(id, { ...sensor.spec, state }, by, at);
        const node = kind === 'farm_node' ? store.farmNodes.get(id) : undefined;
        if (node) store.farmNodes.put(id, { ...node.spec, state }, by, at);
      }
    }
    if (!down) publish(by);
  });

  /** Keeps decoys of an engaged switch paused on release (`keepPausedOnRelease`). */
  const keepPaused = (id: string, keep: S.KeepPaused): S.KillSwitch => {
    const k = store.killSwitches.get(id);
    if (!k) problem('not_found', 'no such kill switch');
    if (k.state !== 'engaged') problem('conflict', 'the kill switch is not engaged');
    if (k.scope === 'session')
      problem('policy_violation', 'session kill switches are one-shot; nothing to release');
    const paused = new Set((k.previous ?? []).map((p) => p.object));
    const unknown = (keep.decoys ?? []).find((d) => !paused.has(`decoy:${d}`));
    if (unknown !== undefined) invalid('decoys', `the switch did not pause decoy \`${unknown}\``);
    const all = keep.all === true || k.keep_paused?.all === true;
    const decoys = [...new Set([...(k.keep_paused?.decoys ?? []), ...(keep.decoys ?? [])])];
    const next: S.KillSwitch = {
      ...k,
      keep_paused: { ...(all ? { all } : {}), ...(decoys.length ? { decoys } : {}) },
    };
    store.killSwitches.set(id, next);
    return served(store, next, ctx.now);
  };

  /** Reads as served now; the nodes then poll, so a later read sees what they took. */
  const read = <T>(serve: () => T): T => {
    const out = serve();
    poll(store, ctx.now);
    return out;
  };

  // --- Node credentials --------------------------------------------------------------------

  const issue = (node: S.NodeRef, body: S.NewNodeCredential, by: string) => {
    const days = body.ttl_days ?? NODE_CREDENTIAL_MAX_DAYS;
    if (days < 1 || days > NODE_CREDENTIAL_MAX_DAYS)
      invalid('ttl_days', `1 to ${NODE_CREDENTIAL_MAX_DAYS} days`);
    const id = typedId(store.rng, 'ncr');
    const at = store.tick();
    const view: S.NodeCredentialView = {
      id,
      node,
      created_at: iso(at),
      created_by: by,
      expires_at: iso(at + days * DAY),
      last_used_at: null,
      revoked_at: null,
      etag: `"ncr-${id.slice(4, 12)}-1"`,
    };
    store.credentials.set(id, { view, revision: 1 });
    const body201: S.IssuedNodeCredential = {
      id,
      node,
      expires_at: view.expires_at,
      token: `rshn_${id}.${store.rng.id(40)}`,
    };
    return { status: 201 as const, body: body201 };
  };

  // --- Templates ---------------------------------------------------------------------------

  const templateRevisions = new Map<string, number>();
  const templateTag = (name: string) => `"tpl-${name}-${templateRevisions.get(name) ?? 1}"`;
  const template = (name: string): S.CampaignTemplate => {
    const t = store.templates.get(name);
    if (!t) problem('not_found', 'no such campaign template');
    return t;
  };
  const checkTemplate = (t: S.CampaignTemplate) => {
    nameOk(t.name);
    if (!store.versions.get(t.profile)) invalid('profile', 'no such profile version');
    if (t.surfaces.length === 0) invalid('surfaces', 'at least one surface');
    if (t.placements.length === 0 || t.placements.some((p) => p.count < 1))
      invalid('placements', 'at least one placement of one decoy or more');
    const per = t.addresses_per_decoy ?? 1;
    if (per < 1 || per > 16) invalid('addresses_per_decoy', '1 to 16');
  };

  const applyTemplate = (name: string, body: S.ApplyTemplate, by: string): S.AppliedCampaign => {
    const tpl = store.templates.get(name);
    if (!tpl) problem('not_found', 'no such campaign template');
    const reason = body.reason.trim();
    if (reason.length === 0 || reason.length > 1000)
      invalid('reason', 'give a reason of 1 to 1000 characters');
    // A template name may be longer than a prefix.
    const prefix = body.name_prefix ?? [...tpl.name].slice(0, 48).join('');
    if (!/^[A-Za-z0-9._-]{1,48}$/.test(prefix))
      invalid('name_prefix', '1–48 characters of letters, digits, `.`, `_`, `-`');
    const total = tpl.placements.reduce((n, p) => n + p.count, 0);
    if (body.personas.length !== total) invalid('personas', `one persona per decoy: ${total}`);
    const internet = isInternetFacing(tpl.exposure);
    const activate = body.activate ?? false;
    if (internet && activate)
      approvalRequired(
        'decoy.exposure',
        'internet exposure (apply without `activate`, then file one request per decoy)',
      );
    const live = store.decoys.specs().filter((d) => d.lifecycle !== 'retired');
    const seen = new Set<string>();
    body.personas.forEach((p, i) => {
      if (seen.has(p)) invalid(`personas.${i}`, 'listed twice: every decoy needs its own persona');
      seen.add(p);
      if (live.some((d) => d.persona === p))
        invalid(`personas.${i}`, 'another decoy uses this persona');
      if (!store.personas.get(p)) invalid(`personas.${i}`, 'no such persona');
    });
    const version = store.versions.get(tpl.profile);
    if (!version)
      problem(
        'policy_violation',
        `the template's profile version ${tpl.profile} is not registered`,
      );
    const channel = version.spec.channel;
    if (channel === 'withdrawn')
      problem('policy_violation', `the template's profile version ${tpl.profile} is withdrawn`);
    if (activate && channel === 'development')
      problem(
        'policy_violation',
        'a campaign deploys a `canary` or `fleet` version, not a `development` one',
      );
    const groups = [...new Set(tpl.placements.map((p) => p.sensor_group))];
    const given = body.addresses ?? {};
    for (const g of Object.keys(given))
      if (!groups.includes(g))
        invalid(
          `addresses.${g.slice(0, 64)}`,
          'no placement of the template uses this sensor group',
        );
    const used = new Set(live.flatMap((d) => d.addresses));
    const pools = new Map<string, string[]>();
    for (const g of groups) {
      const owned = store.sensors
        .specs()
        .filter((s) => s.group === g && s.state !== 'retired')
        .flatMap((s) => s.addresses);
      const list = given[g];
      if (list) {
        list.forEach((a, i) => {
          if (list.indexOf(a) !== i) invalid(`addresses.${g}.${i}`, 'listed twice');
          if (!owned.includes(a))
            invalid(`addresses.${g}.${i}`, 'no sensor of this group owns this address');
          if (used.has(a)) invalid(`addresses.${g}.${i}`, 'another decoy uses this address');
        });
        pools.set(g, [...list]);
      } else pools.set(g, [...new Set(owned.filter((a) => !used.has(a)))]);
    }
    const per = tpl.addresses_per_decoy ?? 1;
    const short: S.FieldProblem[] = [];
    for (const g of groups) {
      const need = tpl.placements
        .filter((p) => p.sensor_group === g)
        .reduce((n, p) => n + p.count * per, 0);
      const have = pools.get(g)?.length ?? 0;
      if (have < need)
        short.push({
          location: 'body',
          field: `addresses.${g}`,
          message: `sensor group \`${g}\` has ${have} free addresses; the template needs ${need}`,
        });
    }
    if (short.length > 0)
      problem('policy_violation', 'not enough free addresses', { errors: short });

    const campaign = typedId(store.rng, 'cmp');
    const exposure: S.ExposureClass = internet ? 'lab' : tpl.exposure;
    const decoys: S.Decoy[] = [];
    const personas = [...body.personas];
    for (const p of tpl.placements) {
      const pool = pools.get(p.sensor_group) ?? [];
      for (let n = 0; n < p.count; n++) {
        decoys.push({
          id: typedId(store.rng, 'dcy'),
          name: `${prefix}-${String(decoys.length + 1).padStart(3, '0')}`,
          persona: personas.shift() ?? '',
          profiles: [
            {
              profile: tpl.profile,
              surfaces: tpl.surfaces,
              vuln_packs: body.vuln_packs ?? tpl.vuln_packs ?? [],
            },
          ],
          addresses: pool.splice(0, per),
          sensor_group: p.sensor_group,
          exposure,
          lifecycle: activate ? 'active' : 'draft',
          labels: { ...(tpl.labels ?? {}), 'rsh.campaign': campaign, 'rsh.template': tpl.name },
          egress: { mode: 'deny_all' },
          approvals: [],
        });
      }
    }
    if (activate) {
      for (const d of decoys) {
        const k = switchHolds(store).stopsDecoy(d);
        if (k) problem('conflict', `kill switch ${k.id} covers these decoys`);
      }
      ensurePublishable(decoys);
    }
    const at = store.tick();
    const views = decoys.map((d) => store.decoys.put(d.id, d, by, at));
    return {
      campaign,
      template: tpl.name,
      decoys: views,
      approvals_needed: internet
        ? views.map((v) => ({
            decoy: v.id,
            kind: 'decoy.exposure',
            change: { exposure: tpl.exposure },
          }))
        : [],
      profile_channel: channel,
      ...(activate ? republish(by) : {}),
    };
  };

  return {
    catalogs: {
      listDecoys: DECOY_CATALOG,
      listSensors: SENSOR_CATALOG,
      listFarmNodes: FARM_NODE_CATALOG,
      listTwinPools: TWIN_POOL_CATALOG,
      listPersonas: PERSONA_CATALOG,
      listProfileVersions: PROFILE_VERSION_CATALOG,
      listNodeCredentials: NODE_CREDENTIAL_CATALOG,
      listKillSwitches: KILL_SWITCH_CATALOG,
      listCampaignTemplates: TEMPLATE_CATALOG,
      listHoneypotTags: HONEYPOT_TAG_CATALOG,
    },
    handlers: {
      ...honeypotTagHandlers(store, ctx),

      // Decoys
      listDecoys: (req) => listPage(req, store.decoys.values(), DECOY_SPEC),
      getDecoy: (req) => ok(found(store.decoys, req.path.id, 'decoy')),
      createDecoy: (req) => {
        const d = req.body;
        validateDecoy(d);
        if (d.lifecycle !== 'draft') invalid('lifecycle', 'a new decoy starts in `draft`');
        if (isInternetFacing(d.exposure)) approvalRequired('decoy.exposure', 'internet exposure');
        if (egressOf(d) !== canonical(DEFAULT_EGRESS))
          approvalRequired('decoy.egress_policy', 'an egress policy other than deny-all');
        if (d.twin_policy?.enabled) approvalRequired('decoy.twin_policy', 'twin promotion');
        if ((d.approvals ?? []).length > 0)
          invalid('approvals', 'approvals are recorded by the approval flow');
        checkReferences(d);
        refuse(switchHolds(store).checkDecoy(null, d));
        return createIn(store.decoys, d.id, d, who(req.principal));
      },
      replaceDecoy: (req) => {
        const d = req.body;
        const res = replaceIn(store.decoys, req, d, d.id, 'decoy', (next, old) => {
          validateDecoy(next);
          if (needsExposureApproval(old, next, []))
            approvalRequired('decoy.exposure', 'widening what faces the Internet');
          if (egressOf(next) !== egressOf(old))
            approvalRequired('decoy.egress_policy', 'an egress policy change');
          if (twinOf(next) !== twinOf(old))
            approvalRequired('decoy.twin_policy', 'a twin policy change');
          if (canonical(next.approvals ?? []) !== canonical(old.approvals ?? []))
            invalid('approvals', 'approvals are recorded by the approval flow');
          if (next.lifecycle !== old.lifecycle)
            invalid('lifecycle', 'use POST /api/v1/decoys/{id}/lifecycle');
          checkReferences(next);
          refuse(switchHolds(store).checkDecoy(old, next));
        });
        return decoyWritten(res, isDeployedState(res.body.spec.lifecycle), who(req.principal));
      },
      setDecoyLifecycle: (req) => {
        const cur = found(store.decoys, req.path.id, 'decoy');
        checkIfMatch(req, cur.meta.etag);
        const from = cur.spec.lifecycle;
        const to = req.body.state;
        if (!(to === 'active' || to === 'paused' || to === 'retired') || !canTransition(from, to))
          problem('policy_violation', `cannot go from \`${from}\` to \`${to}\``);
        if (to === 'active') {
          const k = switchHolds(store).stopsDecoy(cur.spec);
          if (k) problem('conflict', `kill switch ${k.id} covers this decoy`);
          // The mock's organisation lists no internal range of its own (`getInternalRanges`).
          const approvers = new Set(
            (cur.spec.approvals ?? []).filter((a) => a.scope === 'exposure').map((a) => a.approver),
          );
          if (facesInternet(cur.spec, []) && approvers.size < 2) {
            const address = publicAddress(cur.spec.addresses, []);
            approvalRequired(
              'decoy.exposure',
              address
                ? `a decoy on ${address}, which is not an internal address (file the request with an internet-facing exposure class),`
                : 'an internet-facing decoy',
            );
          }
        }
        const res = ok(
          store.decoys.put(
            cur.id,
            { ...cur.spec, lifecycle: to },
            who(req.principal),
            store.tick(),
          ),
        );
        return decoyWritten(res, isDeployedState(from) || isDeployedState(to), who(req.principal));
      },
      rotateDecoy: (req) => {
        const cur = found(store.decoys, req.path.id, 'decoy');
        checkIfMatch(req, cur.meta.etag);
        const old = cur.spec;
        const body = req.body;
        if (!['active', 'burned', 'paused', 'rotating'].includes(old.lifecycle))
          problem(
            'policy_violation',
            `a \`${old.lifecycle}\` decoy cannot be rotated (active, burned, paused or rotating only)`,
          );
        const reason = body.reason.trim();
        if (reason.length === 0 || reason.length > 1000)
          invalid('reason', 'give a reason of 1 to 1000 characters');
        const errors: S.FieldProblem[] = [];
        if (body.addresses.length === 0 || body.addresses.length > 256)
          errors.push({ location: 'body', field: 'addresses', message: '1 to 256 addresses' });
        body.addresses.forEach((a, i) => {
          if (body.addresses.indexOf(a) !== i)
            errors.push({ location: 'body', field: `addresses.${i}`, message: 'listed twice' });
          else if (old.addresses.includes(a))
            errors.push({
              location: 'body',
              field: `addresses.${i}`,
              message:
                'a current address: rotation moves the decoy away from every current address',
            });
        });
        if (body.persona === old.persona)
          errors.push({
            location: 'body',
            field: 'persona',
            message: 'rotation needs a new persona',
          });
        const g = body.sensor_group;
        if (g !== null && g !== undefined && (g.length === 0 || g.length > 64))
          errors.push({ location: 'body', field: 'sensor_group', message: '1 to 64 characters' });
        if (errors.length > 0) problem('validation_failed', errors[0]?.message, { errors });
        const exposure = body.exposure ?? old.exposure;
        if (exposure !== old.exposure && isInternetFacing(exposure))
          approvalRequired('decoy.exposure', 'internet exposure');
        if (isInternetFacing(exposure) && body.addresses.length > old.addresses.length)
          problem(
            'policy_violation',
            'an internet-facing decoy rotates to at most as many addresses as it has: more addresses widen its exposure',
          );
        if (!store.personas.get(body.persona)) invalid('persona', 'no such persona');
        const next: S.Decoy = {
          ...old,
          addresses: [...body.addresses],
          persona: body.persona,
          sensor_group: g ?? old.sensor_group,
          exposure,
          lifecycle: old.lifecycle === 'paused' ? 'paused' : 'rotating',
        };
        if (isExposedState(next.lifecycle)) {
          const k = switchHolds(store).stopsDecoy(next);
          if (k) problem('conflict', `kill switch ${k.id} covers this decoy`);
        }
        refuse(switchHolds(store).checkDecoy(old, next));
        ensurePublishable([next]);
        const by = who(req.principal);
        const v = store.decoys.put(cur.id, next, by, store.tick());
        const published = republish(by);
        const rotation: S.DecoyRotation = {
          decoy: v,
          previous: {
            addresses: [...old.addresses],
            persona: old.persona,
            sensor_group: old.sensor_group,
            exposure: old.exposure,
            lifecycle: old.lifecycle,
          },
          ...published,
        };
        return { status: 200, body: rotation, etag: v.meta.etag };
      },
      deleteDecoy: (req) => {
        const cur = found(store.decoys, req.path.id, 'decoy');
        if (cur.spec.lifecycle !== 'draft' && cur.spec.lifecycle !== 'retired')
          problem('conflict', 'retire the decoy before deleting it');
        refuse(switchHolds(store).checkDeleteDecoy(cur.spec));
        return deleteIn(store.decoys, req, 'decoy');
      },

      // Desired state
      getPublishedDesiredState: () => ({ status: 200, body: summary() }),
      previewDesiredState: () => {
        const generation = (store.publication?.generation ?? 0) + 1;
        const state = assemble(store, generation, ctx.now);
        return {
          status: 200,
          body: {
            state,
            findings: validateState(state),
            published_generation: store.publication?.generation ?? null,
          },
        };
      },
      publishDesiredState: (req) => {
        const findings = validateState(assemble(store, 0, ctx.now));
        if (findings.length > 0)
          problem(
            'policy_violation',
            'the desired state does not validate; nothing was published',
            {
              errors: findings.slice(0, 200).map((f) => ({
                location: 'body' as const,
                field: f.path,
                message: `${f.code}: ${f.message}`,
              })),
            },
          );
        const down = signerDown();
        if (down) problem('unavailable', down);
        return { status: 201, body: publish(who(req.principal)) };
      },

      // Sensors
      listSensors: (req) => listPage(req, store.sensors.values(), SENSOR_SPEC),
      getSensor: (req) => ok(found(store.sensors, req.path.id, 'sensor')),
      createSensor: (req) => {
        refuse(switchHolds(store).checkSensor(null, req.body));
        return createIn(store.sensors, req.body.id, req.body, who(req.principal));
      },
      replaceSensor: (req) => {
        const res = replaceIn(store.sensors, req, req.body, req.body.id, 'sensor', (next, old) =>
          refuse(switchHolds(store).checkSensor(old, next)),
        );
        return { ...res, body: { ...res.body, ...republishSensors(who(req.principal)) } };
      },
      deleteSensor: (req) => {
        const cur = found(store.sensors, req.path.id, 'sensor');
        refuse(switchHolds(store).checkDeleteSensor(cur.spec));
        const res = deleteIn(store.sensors, req, 'sensor');
        const { publication_error: why } = republishSensors(who(req.principal));
        if (why)
          problem('unavailable', `the sensor is deleted, but nodes do not know it yet: ${why}`);
        return res;
      },
      issueSensorCredential: (req) => {
        const s = found(store.sensors, req.path.id, 'sensor');
        return issue({ kind: 'sensor', sensor_id: s.spec.id }, req.body, who(req.principal));
      },

      // Farm nodes
      listFarmNodes: (req) => listPage(req, store.farmNodes.values(), FARM_SPEC),
      getFarmNode: (req) => ok(found(store.farmNodes, req.path.id, 'farm node')),
      createFarmNode: (req) => {
        nameOk(req.body.name);
        return createIn(store.farmNodes, req.body.name, req.body, who(req.principal));
      },
      replaceFarmNode: (req) => {
        const before = store.farmNodes.get(req.path.id)?.spec.state;
        const res = replaceIn(store.farmNodes, req, req.body, req.body.name, 'farm node', (n) =>
          nameOk(n.name),
        );
        const after = req.body.state;
        if (before !== after) {
          const name = req.body.name;
          const by = who(req.principal);
          if (after === 'retired') startLeaving(name, false, by);
          else {
            // Brought back before it stopped: the same token serves.
            if (before === 'retired') store.leaving = store.leaving.filter((l) => l.node !== name);
            republish(by);
          }
        }
        return res;
      },
      deleteFarmNode: (req) => {
        const cur = found(store.farmNodes, req.path.id, 'farm node');
        const res = deleteIn(store.farmNodes, req, 'farm node');
        startLeaving(cur.id, true, who(req.principal));
        return res;
      },
      issueFarmNodeCredential: (req) => {
        const n = found(store.farmNodes, req.path.id, 'farm node');
        return issue({ kind: 'farm_node', name: n.id }, req.body, who(req.principal));
      },

      // Twin pools
      listTwinPools: (req) => listPage(req, store.twinPools.values(), POOL_SPEC),
      getTwinPool: (req) => ok(found(store.twinPools, req.path.id, 'twin pool')),
      createTwinPool: (req) => {
        nameOk(req.body.name);
        return createIn(store.twinPools, req.body.name, req.body, who(req.principal));
      },
      replaceTwinPool: (req) =>
        replaceIn(store.twinPools, req, req.body, req.body.name, 'twin pool', (n) =>
          nameOk(n.name),
        ),
      deleteTwinPool: (req) =>
        deleteIn(store.twinPools, req, 'twin pool', (name) =>
          store.decoys.specs().some((d) => d.twin_policy?.enabled && d.twin_policy.pool === name)
            ? 'a decoy promotes to this pool'
            : null,
        ),

      // Node credentials
      listNodeCredentials: (req) =>
        listPage(
          req,
          [...store.credentials.values()].map((c) => c.view),
          CREDENTIAL_SPEC,
        ),
      rotateNodeCredential: (req) => {
        const rec = store.credentials.get(req.path.id);
        if (!rec) problem('not_found', 'no such node credential');
        checkIfMatch(req, rec.view.etag);
        const old = rec.view;
        if (old.node.kind === 'farm_node') {
          const name = old.node.name;
          if (store.leaving.some((l) => l.node === name))
            problem(
              'conflict',
              'the node was removed and is being told to stop; revoke the credential',
            );
        }
        const at = store.tick();
        if (old.revoked_at || at >= Date.parse(old.expires_at) || old.replaced_by)
          problem(
            'conflict',
            'only a live credential that was not rotated yet rotates; issue a new one',
          );
        const overlap = req.body.overlap_seconds ?? ROTATION_OVERLAP_SECONDS;
        if (overlap < 0 || overlap > MAX_ROTATION_OVERLAP_SECONDS)
          invalid('overlap_seconds', `0 to ${MAX_ROTATION_OVERLAP_SECONDS}`);
        const issued = issue(old.node, { ttl_days: req.body.ttl_days }, who(req.principal));
        const revision = rec.revision + 1;
        store.credentials.set(old.id, {
          revision,
          view: {
            ...old,
            replaced_by: issued.body.id,
            ...(overlap === 0
              ? { revoked_at: iso(at) }
              : { expires_at: iso(Math.min(Date.parse(old.expires_at), at + overlap * 1000)) }),
            etag: `"ncr-${old.id.slice(4, 12)}-${revision}"`,
          },
        });
        return { status: 201 as const, body: { ...issued.body, replaces: old.id } };
      },
      revokeNodeCredential: (req) => {
        const rec = store.credentials.get(req.path.id);
        if (!rec) problem('not_found', 'no such node credential');
        checkIfMatch(req, rec.view.etag);
        if (!rec.view.revoked_at) {
          const revision = rec.revision + 1;
          store.credentials.set(rec.view.id, {
            revision,
            view: {
              ...rec.view,
              revoked_at: iso(store.tick()),
              etag: `"ncr-${rec.view.id.slice(4, 12)}-${revision}"`,
            },
          });
        }
        return noContent;
      },

      // Personas
      listPersonas: (req) =>
        listPage(
          req,
          store.personas.values().map((v) => redact(v, req.principal)),
          PERSONA_SPEC,
        ),
      getPersona: (req) => {
        const v = redact(found(store.personas, req.path.id, 'persona'), req.principal);
        return ok(v);
      },
      createPersona: (req) => {
        const p = { ...req.body, id: req.body.id ?? typedId(store.rng, 'prs') };
        if (p.persona.trim() === '') invalid('persona', 'required');
        return createIn(store.personas, p.id, p, who(req.principal));
      },
      replacePersona: (req) => {
        const res = replaceIn(store.personas, req, req.body, req.body.id ?? '', 'persona', (p) => {
          if (p.persona.trim() === '') invalid('persona', 'required');
        });
        const used = store.decoys
          .specs()
          .some((d) => d.persona === res.body.id && isDeployedState(d.lifecycle));
        return used ? { ...res, body: { ...res.body, ...republish(who(req.principal)) } } : res;
      },
      deletePersona: (req) =>
        deleteIn(store.personas, req, 'persona', (id) =>
          store.decoys.specs().some((d) => d.persona === id) ? 'a decoy uses this persona' : null,
        ),
      checkPersona: (req) => {
        const v = found(store.personas, req.path.id, 'persona');
        return { status: 200, body: checkPersona(v.spec) };
      },

      // Profile versions
      listProfileVersions: (req) => listPage(req, store.versions.values(), VERSION_SPEC),
      getProfileVersion: (req) => ok(found(store.versions, req.path.id, 'profile version')),
      uploadProfileBundle: async (req) => {
        const v = found(store.versions, req.path.id, 'profile version').spec;
        if (v.channel === 'withdrawn') problem('policy_violation', 'this version is withdrawn');
        const files = new Map(
          Object.entries(req.body.files).map(([path, encoded]) => {
            let binary = '';
            try {
              binary = atob(encoded);
            } catch {
              invalid('files', `\`${path}\` is not base64`);
            }
            return [path, Uint8Array.from(binary, (c) => c.charCodeAt(0))] as const;
          }),
        );
        const manifest = files.get('manifest.yaml');
        if (!manifest) invalid('files', 'manifest.yaml is required');
        const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', manifest));
        const sha = [...digest].map((b) => b.toString(16).padStart(2, '0')).join('');
        if (sha !== v.bundle_sha256)
          invalid('files', 'the SHA-256 of manifest.yaml is not the registered bundle_sha256');
        const signature = files.get('signature.yaml');
        const keyId = signature
          ? (/^key_id:\s*(\S+)/m.exec(new TextDecoder().decode(signature))?.[1] ??
            'illustrative-key')
          : null;
        if (v.signed_by && keyId && v.signed_by !== keyId)
          invalid(
            'files',
            `signature.yaml is by key \`${keyId}\`, the record says \`${v.signed_by}\``,
          );
        const used = store.decoys
          .specs()
          .some(
            (d) => isDeployedState(d.lifecycle) && d.profiles.some((b) => b.profile === v.profile),
          );
        const published = used ? republish(who(req.principal)) : {};
        const delivered =
          v.channel === 'canary' ||
          v.channel === 'fleet' ||
          store.farmNodes.specs().some((n) => n.labels?.['rsh.development-releases']);
        const notDelivered =
          used && !published.publication_error && !delivered
            ? {
                publication_error: `the version is in \`${v.channel}\`: no farm node gets it until it is promoted, or labelled \`rsh.development-releases\``,
              }
            : {};
        return {
          status: 200,
          body: {
            profile: v.profile,
            bundle_sha256: v.bundle_sha256,
            files: files.size,
            bytes: [...files.values()].reduce((n, f) => n + f.length, 0),
            signature_key_id: keyId,
            ...published,
            ...notDelivered,
          },
        };
      },
      registerProfileVersion: (req) => {
        if ((req.body.notes ?? '').length > 2000) invalid('notes', 'at most 2000 characters');
        if (req.body.channel !== 'development')
          problem(
            'policy_violation',
            'a version is registered in `development`; promote it with `promoteProfileVersion`',
          );
        return createIn(store.versions, req.body.profile, req.body, who(req.principal));
      },
      replaceProfileVersion: (req) =>
        replaceIn(store.versions, req, req.body, req.body.profile, 'profile version', (n, o) => {
          if (n.bundle_sha256 !== o.bundle_sha256)
            problem(
              'policy_violation',
              'a registered version is immutable; register a new version',
            );
          if (n.channel !== o.channel && (n.channel !== 'withdrawn' || o.channel === 'withdrawn'))
            problem(
              'policy_violation',
              'the channel changes here only to `withdrawn`; promote with `promoteProfileVersion`',
            );
          if ((n.notes ?? '').length > 2000) invalid('notes', 'at most 2000 characters');
        }),
      deleteProfileVersion: (req) =>
        deleteIn(store.versions, req, 'profile version', (ref) =>
          store.decoys.specs().some((d) => d.profiles.some((b) => b.profile === ref))
            ? 'a decoy uses this profile version'
            : null,
        ),

      // Kill switches
      listKillSwitches: (req) =>
        read(() =>
          listPage(
            req,
            [...store.killSwitches.values()].map((k) => served(store, k, ctx.now)),
            SWITCH_SPEC,
          ),
        ),
      getKillSwitch: (req) => {
        const k = store.killSwitches.get(req.path.id);
        if (!k) problem('not_found', 'no such kill switch');
        return read(() => ({ status: 200, body: served(store, k, ctx.now) }));
      },
      engageKillSwitch: (req) => ({ status: 201, body: engage(req.body, who(req.principal)) }),
      keepPausedOnRelease: (req) => ({ status: 200, body: keepPaused(req.path.id, req.body) }),

      // Health and templates
      getFleetHealth: () => ({ status: 200, body: health() }),
      listCampaignTemplates: (req) => listPage(req, [...store.templates.values()], TEMPLATE_SPEC),
      getCampaignTemplate: (req) => {
        const t = template(req.path.id);
        return { status: 200, body: t, etag: templateTag(t.name) };
      },
      createCampaignTemplate: (req) => {
        checkTemplate(req.body);
        if (store.templates.has(req.body.name))
          problem('already_exists', 'a campaign template with this name already exists');
        store.templates.set(req.body.name, req.body);
        return { status: 201, body: req.body, etag: templateTag(req.body.name) };
      },
      replaceCampaignTemplate: (req) => {
        const old = template(req.path.id);
        checkIfMatch(req, templateTag(old.name));
        if (req.body.name !== old.name) invalid('name', 'the name stays');
        checkTemplate(req.body);
        store.templates.set(old.name, req.body);
        templateRevisions.set(old.name, (templateRevisions.get(old.name) ?? 1) + 1);
        return { status: 200, body: req.body, etag: templateTag(old.name) };
      },
      deleteCampaignTemplate: (req) => {
        const old = template(req.path.id);
        checkIfMatch(req, templateTag(old.name));
        store.templates.delete(old.name);
        return noContent;
      },

      getInternalRanges: () => ({ status: 200, body: { ranges: [] } }),
      applyCampaignTemplate: (req) => ({
        status: 201,
        body: applyTemplate(req.path.id, req.body, who(req.principal)),
      }),
    },
  };
});
