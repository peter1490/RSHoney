/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `profiles` API module (crates/rsh-api/src/modules/profiles): the profile registry,
 * lab scorecards and diffs, corpora, the miss queue (replay 202, close with If-Match), the
 * release pipeline with its fidelity gate and two-person gate override, and decoy vuln packs.
 * The rules follow the API's handlers: transitions go forward one step, a rejected signature or a
 * digest mismatch is never overridable, the second person must differ from the first, a request
 * goes stale when the version changes.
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
import type * as S from '@/api/schemas';
import { decidePermission } from '@/api/access';
import { whoAmIFor } from '@/api/mock/mockTransport';
import {
  CORPUS_CATALOG,
  LAB_JOB_CATALOG,
  LAB_WORKER_CATALOG,
  MISS_CATALOG,
  PROFILE_CATALOG,
} from './catalog';
import {
  blockersOf,
  decoyView,
  diffOf,
  labPresence,
  labWorkerUsable,
  missView,
  profileName,
  profilesState,
  scorecardOf,
  versionView,
  versionsOf,
  type ProfilesState,
} from './fixtures';

const HOUR = 3_600_000;
/** Lifetime of a gate override request (the API's `approval_ttl`; illustrative default). */
const OVERRIDE_TTL_MS = 24 * HOUR;
/** The server's answer while no worker key is valid. */
const NO_LAB = 'no fidelity lab is configured on this server; nothing was queued or scored';
const MAX_WORKERS = 100;
const DEFAULT_KEY_LIFETIME_MS = 90 * 24 * HOUR;
const REFERENCE = /^[a-z0-9._-]{1,64}$/;

function profileRows(state: ProfilesState): S.ProfileSummary[] {
  const byName = new Map<string, S.ProfileSummary>();
  const boundByName = new Map<string, number>();
  const bound = new Map<string, number>();
  for (const d of state.decoys.values()) {
    bound.set(d.profile, (bound.get(d.profile) ?? 0) + 1);
    const n = profileName(d.profile);
    boundByName.set(n, (boundByName.get(n) ?? 0) + 1);
  }
  const open = new Map<string, number>();
  for (const m of state.misses.values())
    if (m.miss.status !== 'closed') {
      const n = profileName(m.miss.profile);
      open.set(n, (open.get(n) ?? 0) + 1);
    }
  const names = [...new Set([...state.versions.values()].map((v) => v.name))].sort();
  for (const name of names) {
    const versions = versionsOf(state, name);
    byName.set(name, {
      name,
      fleet: versions.find((v) => v.channel === 'fleet')?.version ?? null,
      canary: versions.find((v) => v.channel === 'canary')?.version ?? null,
      decoys: boundByName.get(name) ?? 0,
      open_misses: open.get(name) ?? 0,
      versions: versions.map((v) => ({
        version: v.version,
        profile: v.key,
        channel: v.channel,
        bundle_sha256: v.channel === null ? null : v.bundleSha256,
        signature: v.registry?.signature.status ?? null,
        gate: v.registry?.gate.status ?? null,
        digest_matches:
          v.channel !== null && v.registry ? v.registry.bundleSha256 === v.bundleSha256 : null,
        decoys: bound.get(v.key) ?? 0,
        gate_override: latestOverride(state, v.key),
      })),
    });
  }
  return [...byName.values()];
}

const nonNull = <T>(v: T | null | undefined): v is T => v !== null && v !== undefined;

const PROFILE_SPEC: ListSpec<S.ProfileSummary> = {
  catalog: PROFILE_CATALOG,
  fields: {
    name: (p) => p.name,
    version: (p) => p.versions.map((v) => v.version),
    channel: (p) => p.versions.map((v) => v.channel).filter(nonNull),
    gate: (p) => p.versions.map((v) => v.gate).filter(nonNull),
    signature: (p) => p.versions.map((v) => v.signature).filter(nonNull),
    fleet: (p) => p.fleet ?? null,
    decoys: (p) => p.decoys,
    open_misses: (p) => p.open_misses,
  },
  freeText: (p) => [p.name],
  id: (p) => p.name,
};

const CORPUS_SPEC: ListSpec<S.CorpusSet> = {
  catalog: CORPUS_CATALOG,
  fields: {
    id: (c) => c.id,
    set: (c) => c.set,
    version: (c) => c.version,
    probes: (c) => c.probes,
    service: (c) => c.services ?? [],
    tag: (c) => c.tags ?? [],
    lint: (c) => c.lint ?? null,
    updated_at: (c) => c.updated_at,
    description: (c) => c.description ?? '',
  },
  freeText: (c) => [c.description ?? '', c.set],
  id: (c) => c.id,
};

const MISS_SPEC: ListSpec<S.MissView> = {
  catalog: MISS_CATALOG,
  fields: {
    id: (m) => m.id,
    profile: (m) => m.profile,
    reason: (m) => m.reason,
    basis: (m) => m.basis,
    status: (m) => m.status,
    first_seen: (m) => m.first_seen,
    last_seen: (m) => m.last_seen,
    count: (m) => m.count,
    decoy: (m) => m.decoys ?? [],
    session: (m) => m.sessions ?? [],
    protocol: (m) => m.request.protocol,
    method: (m) => m.request.method ?? null,
    target: (m) => m.request.target ?? '',
    resolution: (m) => m.closure?.resolution ?? null,
  },
  freeText: (m) => [m.request.target ?? '', m.request.excerpt ?? ''],
  id: (m) => m.id,
};

const LAB_JOB_SPEC: ListSpec<S.LabJobView> = {
  catalog: LAB_JOB_CATALOG,
  fields: {
    id: (j) => j.id,
    kind: (j) => j.kind,
    state: (j) => j.state,
    queued_by: (j) => j.queued_by,
    queued_at: (j) => j.queued_at,
    finished_at: (j) => j.finished_at ?? null,
    attempts: (j) => j.attempts,
    detail: (j) => j.detail ?? '',
  },
  freeText: (j) => [j.detail ?? ''],
  id: (j) => j.id,
};

const LAB_WORKER_SPEC: ListSpec<S.LabWorkerView> = {
  catalog: LAB_WORKER_CATALOG,
  fields: {
    id: (w) => w.id,
    name: (w) => w.name,
    created_at: (w) => w.created_at,
    expires_at: (w) => w.expires_at,
    last_used_at: (w) => w.last_used_at ?? null,
  },
  freeText: (w) => [w.name],
  id: (w) => w.id,
};

const isOpen = (j: S.LabJobView) => j.state === 'queued' || j.state === 'leased';

/** The latest gate override filed for a version. */
function latestOverride(state: ProfilesState, ref: string): S.GateOverride | null {
  const all = [...state.overrides.values()].filter((o) => o.version === ref);
  all.sort((a, b) => a.requested_at.localeCompare(b.requested_at));
  return all.at(-1) ?? null;
}

function invalid(field: string, message: string, location: S.Location = 'body'): never {
  problem('validation_failed', message, { errors: [{ location, field, message }] });
}

function missStats(state: ProfilesState, name: string): S.MissStats {
  const all = [...state.misses.values()]
    .map((m) => m.miss)
    .filter((m) => profileName(m.profile) === name);
  const closed = all.filter((m) => m.status === 'closed');
  const hours = closed
    .map((m) =>
      m.closure ? (Date.parse(m.closure.closed_at) - Date.parse(m.first_seen)) / HOUR : null,
    )
    .filter(nonNull)
    .sort((a, b) => a - b);
  return {
    open: all.filter((m) => m.status === 'open').length,
    in_lab: all.filter((m) => m.status === 'replaying' || m.status === 'replayed').length,
    closed: closed.length,
    requests: all.reduce((n, m) => n + m.count, 0),
    median_hours_to_close: hours.length ? (hours[Math.floor(hours.length / 2)] ?? null) : null,
  };
}

function promotion(
  ctx: MockContext,
  state: ProfilesState,
  req: {
    path: { id: string };
    body: S.PromoteVersion;
    ifMatch: string | null;
    principal: { id: string } | null;
  },
  ids: { next: (prefix: string) => string },
): { status: 200 | 202; body: S.PromotionOutcome; etag: string } {
  const rec = state.versions.get(req.path.id);
  if (!rec || rec.channel === null) problem('not_found', 'no such registered profile version');
  checkIfMatch(req, etagFor(`profile_version:${rec.key}`, rec.revision));
  const from = rec.channel;
  const to = req.body.channel;
  if (from === to) problem('conflict', `the version is already on \`${to}\``);
  const forward =
    (from === 'development' && to === 'canary') || (from === 'canary' && to === 'fleet');
  if (!forward) {
    if (from === 'development' && to === 'fleet')
      problem('policy_violation', 'a version goes to `canary` before `fleet`');
    if (from === 'withdrawn')
      problem('policy_violation', 'a withdrawn version cannot be promoted; register a new version');
    problem(
      'policy_violation',
      `promotion goes forward only (\`development\` → \`canary\` → \`fleet\`), not \`${from}\` → \`${to}\``,
    );
  }
  const b = blockersOf(rec);
  const asProblems = (list: string[]) =>
    list.slice(0, 50).map((message) => ({ location: 'path' as const, field: 'id', message }));
  if (b.hard.length > 0)
    problem('policy_violation', 'this version cannot be promoted, even with a gate override', {
      errors: asProblems(b.hard),
    });
  const o = req.body.override ?? null;
  const principal = req.principal?.id ?? 'unknown';
  const gate: S.GateStatus = rec.registry?.gate.status ?? 'not_measured';
  const promote = (executed: S.GateOverride | null) => {
    rec.channel = to;
    rec.revision += 1;
    rec.updated = ctx.now;
    rec.updatedBy = principal;
    const view = versionView(rec);
    if (!view) problem('internal', 'the version lost its registration');
    return {
      status: 200 as const,
      body: {
        status: 'promoted' as const,
        from,
        to,
        blockers: executed?.blockers ?? [],
        gate_override: executed,
        gate,
        version: view,
      },
      etag: view.meta.etag,
    };
  };
  if (b.soft.length === 0) {
    if (o)
      invalid(
        'override',
        'the gate passed and the signature is verified: promote without an override',
      );
    return promote(null);
  }
  if (!o)
    problem(
      'policy_violation',
      'the fidelity gate has not passed or the bundle signature is not verified; promoting anyway needs a two-person gate override (`override.reason`)',
      { errors: asProblems(b.soft) },
    );
  const reason = o.reason?.trim() ?? '';
  if (o.reason !== undefined && o.reason !== null && !o.request) {
    if (reason.length === 0 || reason.length > 1000)
      invalid('override.reason', 'give a reason of 1 to 1000 characters');
    if (o.comment) invalid('override.comment', 'only the second person comments');
    for (const p of state.overrides.values())
      if (
        p.status === 'pending' &&
        Date.parse(p.expires_at) > ctx.now &&
        p.version === rec.key &&
        p.to === to
      )
        problem('conflict', `override request ${p.id} is already pending for this promotion`, {
          approvalId: p.id,
        });
    const ov: S.GateOverride = {
      id: ids.next('apv'),
      version: rec.key,
      from,
      to,
      version_revision: rec.revision,
      blockers: b.soft,
      blockers_sha256: fakeSha256(`blockers:${rec.key}:${b.soft.join('\n')}`),
      reason,
      requested_by: principal,
      requested_at: iso(ctx.now),
      expires_at: iso(ctx.now + OVERRIDE_TTL_MS),
      status: 'pending',
      approved_by: null,
      approved_at: null,
      comment: null,
    };
    state.overrides.set(ov.id, ov);
    const view = versionView(rec);
    if (!view) problem('internal', 'the version lost its registration');
    return {
      status: 202,
      body: {
        status: 'pending_approval',
        from,
        to,
        blockers: b.soft,
        gate_override: ov,
        gate,
        version: view,
      },
      etag: view.meta.etag,
    };
  }
  if (!o.request || o.reason)
    invalid('override', 'give `reason` to request an override, or `request` to execute one');
  const ov = state.overrides.get(o.request);
  if (!ov) invalid('override.request', 'no such override request');
  if (ov.version !== rec.key || ov.to !== to)
    invalid('override.request', 'this request is for another version or channel');
  if (ov.status === 'executed')
    problem('approval_already_executed', undefined, { approvalId: ov.id });
  if (ov.status === 'failed') problem('approval_not_pending', undefined, { approvalId: ov.id });
  if (ctx.now >= Date.parse(ov.expires_at))
    problem('approval_expired', undefined, { approvalId: ov.id });
  if (principal === ov.requested_by)
    problem('self_approval_forbidden', 'the person who requested the override cannot execute it', {
      approvalId: ov.id,
    });
  if (rec.revision !== ov.version_revision || rec.channel !== ov.from)
    problem('approval_stale', 'the version changed after the request; request a new override', {
      approvalId: ov.id,
    });
  const comment = o.comment?.trim() || null;
  if (comment && comment.length > 500) invalid('override.comment', 'at most 500 characters');
  const executed: S.GateOverride = {
    ...ov,
    status: 'executed',
    approved_by: principal,
    approved_at: iso(ctx.now),
    comment,
  };
  state.overrides.set(ov.id, executed);
  return promote(executed);
}

export default defineMock((ctx) => {
  const state = profilesState(ctx);
  const rng = ctx.rng('profiles-actions');
  const ids = { next: (prefix: string) => typedId(rng, prefix) };

  const loadMiss = (id: string) => {
    const rec = state.misses.get(id);
    if (!rec) problem('not_found', 'no such miss');
    return rec;
  };

  return {
    catalogs: {
      listProfiles: PROFILE_CATALOG,
      listCorpora: CORPUS_CATALOG,
      listMisses: MISS_CATALOG,
      listLabJobs: LAB_JOB_CATALOG,
      listLabWorkers: LAB_WORKER_CATALOG,
    },
    handlers: {
      listProfiles: (req) => listPage(req, profileRows(state), PROFILE_SPEC),

      getFidelityScorecard: (req) => {
        const name = req.path.name;
        const only = req.query.version ?? null;
        const versions = versionsOf(state, name).filter((v) => only === null || v.version === only);
        if (versions.length === 0) problem('not_found', 'no such profile version');
        return {
          status: 200,
          body: {
            profile: name,
            misses: missStats(state, name),
            versions: versions.map((v) => ({
              profile: v.key,
              channel: v.channel,
              // A version the registry does not know is never a pass (`unknown_gate`).
              gate: v.registry?.gate ?? {
                status: 'not_measured' as const,
                reasons: ['the profile registry does not know this bundle'],
              },
              signature: v.registry?.signature ?? null,
              scorecard: scorecardOf(v, ctx.now),
              drift: state.drift.get(v.key) ?? null,
              gate_override: latestOverride(state, v.key),
            })),
          },
        };
      },

      getProfileDiff: (req) => {
        const name = req.path.name;
        const limit = req.query.limit ?? 100;
        if (limit < 1 || limit > 500)
          problem('invalid_parameter', 'limit: 1 to 500', {
            errors: [{ location: 'query', field: 'limit', message: '1 to 500' }],
          });
        const all = versionsOf(state, name);
        const v = req.query.version ? all.find((x) => x.version === req.query.version) : all[0];
        if (!v) problem('not_found', 'no such profile version');
        const diff = diffOf(v, ctx.now);
        if (!diff) problem('not_found', 'the lab has no diff of this version');
        const total = diff.probes.length;
        const probe = req.query.probe ?? null;
        const failedOnly = req.query.failed_only ?? false;
        const probes = diff.probes
          .filter((p) => (probe === null || p.probe === probe) && (!failedOnly || !p.passed))
          .slice(0, limit);
        return { status: 200, body: { ...diff, probes, omitted: total - probes.length } };
      },

      listCorpora: (req) => listPage(req, state.corpora, CORPUS_SPEC),

      listMisses: (req) =>
        listPage(
          req,
          [...state.misses.values()].map((m) => missView(m)),
          MISS_SPEC,
        ),

      replayMiss: (req) => {
        const rec = loadMiss(req.path.id);
        const m = rec.miss;
        const reference = req.body.reference ?? null;
        if (reference !== null && !REFERENCE.test(reference))
          invalid('reference', '1–64 of a-z, 0-9, `.`, `_`, `-`');
        if (m.status === 'closed') problem('conflict', 'the miss is closed');
        if ((m.replays ?? []).some((j) => j.state === 'queued' || j.state === 'running'))
          problem('conflict', 'a replay of this miss is already queued or running');
        if (!m.request.request_sha256)
          problem('policy_violation', 'the raw request was not kept: it cannot be replayed');
        if (!state.labWorkers.some((w) => labWorkerUsable(w, ctx.now)))
          problem('not_configured', NO_LAB, { capability: 'fidelity_lab' });
        const job: S.LabJob = {
          id: ids.next('lrp'),
          miss: m.id,
          profile: m.profile,
          queued_at: iso(ctx.now),
          queued_by: req.principal?.id ?? 'unknown',
          reference,
          request_sha256: m.request.request_sha256,
          state: 'queued',
        };
        rec.miss = {
          ...m,
          status: 'replaying',
          replays: [...(m.replays ?? []), job].slice(-20),
          revision: m.revision + 1,
        };
        state.labJobs.unshift({
          id: job.id,
          kind: 'miss_replay',
          spec: {
            kind: 'miss_replay',
            miss: m.id,
            profile: m.profile,
            protocol: m.request.protocol,
            reference,
            request_sha256: job.request_sha256,
          },
          state: 'queued',
          attempts: 0,
          queued_at: job.queued_at,
          queued_by: job.queued_by,
          lab: { worker_last_seen: null },
        });
        return {
          status: 202,
          body: { job, miss: missView(rec), lab: labPresence(state, ctx.now) },
        };
      },

      closeMiss: (req) => {
        const rec = loadMiss(req.path.id);
        const m = rec.miss;
        checkIfMatch(req, etagFor(m.id, m.revision));
        if (m.status === 'closed') problem('conflict', 'the miss is already closed');
        const body = req.body;
        const note = body.note?.trim() || null;
        if (note && note.length > 2000) invalid('note', 'at most 2000 characters');
        if (body.resolution === 'fixed') {
          const fixed = body.fixed_in ?? null;
          if (!fixed) invalid('fixed_in', 'required for `fixed`: the version that answers it');
          if (profileName(fixed) !== profileName(m.profile))
            invalid('fixed_in', 'a version of the same profile');
          if (fixed === m.profile) invalid('fixed_in', 'not the version that missed');
          if (!state.versions.has(fixed)) invalid('fixed_in', 'no such version in the registry');
        }
        if (body.resolution === 'duplicate') {
          const dup = body.duplicate_of ?? null;
          if (!dup) invalid('duplicate_of', 'required for `duplicate`: the miss it repeats');
          if (dup === m.id) invalid('duplicate_of', 'a miss cannot duplicate itself');
          if (!state.misses.has(dup)) invalid('duplicate_of', 'no such miss');
        }
        rec.miss = {
          ...m,
          status: 'closed',
          closure: {
            closed_at: iso(ctx.now),
            closed_by: req.principal?.id ?? 'unknown',
            resolution: body.resolution,
            fixed_in: body.resolution === 'fixed' ? (body.fixed_in ?? null) : null,
            duplicate_of: body.resolution === 'duplicate' ? (body.duplicate_of ?? null) : null,
            note,
          },
          revision: m.revision + 1,
        };
        const view = missView(rec);
        return { status: 200, body: view, etag: view.etag };
      },

      promoteProfileVersion: (req) => promotion(ctx, state, req, ids),

      listLabJobs: (req) => {
        const lab = labPresence(state, ctx.now);
        return listPage(
          req,
          state.labJobs.map((j) => ({ ...j, lab })),
          LAB_JOB_SPEC,
        );
      },

      cancelLabJob: (req) => {
        const job = state.labJobs.find((j) => j.id === req.path.id);
        if (!job) problem('not_found', 'no such lab job');
        const who = req.principal ? whoAmIFor(req.principal, ctx.now) : null;
        const holds = (p: S.Permission) => decidePermission(who, p, ctx.now).allowed;
        if (!holds('deception.manage') && !(job.kind === 'session_replay' && holds('cases.write')))
          problem('forbidden', 'cancelling needs what asking for this job needs', {
            requiredPermission: 'deception.manage',
          });
        if (!isOpen(job)) problem('conflict', 'the job is already finished');
        job.state = 'failed';
        job.detail = `cancelled by ${req.principal?.id ?? 'unknown'}`;
        job.finished_at = iso(ctx.now);
        job.lease_expires_at = null;
        job.not_before = null;
        if (job.spec.kind === 'miss_replay') {
          const rec = state.misses.get(job.spec.miss);
          if (rec && rec.miss.status !== 'closed') {
            const replays = (rec.miss.replays ?? []).map((r) =>
              r.id === job.id ? { ...r, state: 'failed' as const, detail: job.detail } : r,
            );
            const waiting = replays.some((r) => r.state === 'queued' || r.state === 'running');
            const done = replays.some((r) => r.state === 'done');
            rec.miss = {
              ...rec.miss,
              replays,
              status: waiting ? 'replaying' : done ? 'replayed' : 'open',
              revision: rec.miss.revision + 1,
            };
          }
        }
        return { status: 204, body: undefined };
      },

      createProfileLabJob: (req) => {
        const { version, kind } = req.body;
        const reference = req.body.reference ?? null;
        if (reference !== null && kind === 'score') invalid('reference', 'only for `drift`');
        if (reference === null && kind === 'drift')
          invalid('reference', 'name the lab reference to check the version against');
        if (reference !== null && !REFERENCE.test(reference))
          invalid('reference', '1–64 characters of lowercase letters, digits, `.`, `_`, `-`');
        const rec = state.versions.get(`${req.path.name}@${version}`);
        if (!rec) problem('not_found', 'no such profile version');
        if (!state.labWorkers.some((w) => labWorkerUsable(w, ctx.now)))
          problem('not_configured', NO_LAB, { capability: 'fidelity_lab' });
        const pending = state.labJobs.some(
          (j) =>
            isOpen(j) &&
            j.kind === kind &&
            (j.spec.kind === 'score' || j.spec.kind === 'drift') &&
            j.spec.profile === rec.key,
        );
        if (pending)
          problem('conflict', 'this measurement of this version is already queued or running');
        const corpora = state.corpora.map((c) => ({
          set: c.set,
          version: c.version,
          sha256: c.sha256 ?? null,
        }));
        const common = { profile: rec.key, bundle_sha256: rec.bundleSha256, corpora };
        const job: S.LabJobView = {
          id: ids.next('lrp'),
          kind,
          spec:
            kind === 'score'
              ? { kind: 'score', ...common }
              : { kind: 'drift', reference, ...common },
          state: 'queued',
          attempts: 0,
          queued_at: iso(ctx.now),
          queued_by: req.principal?.id ?? 'unknown',
          lab: { worker_last_seen: null },
        };
        state.labJobs.unshift(job);
        return { status: 202, body: { job: { ...job, lab: labPresence(state, ctx.now) } } };
      },

      listLabWorkers: (req) => listPage(req, state.labWorkers, LAB_WORKER_SPEC),

      createLabWorker: (req) => {
        if (!req.principal) problem('human_required', 'a lab worker key is created by a person');
        const name = req.body.name.trim();
        // eslint-disable-next-line no-control-regex -- the server refuses control characters
        if (name.length === 0 || name.length > 200 || /[\u0000-\u001f\u007f]/.test(name))
          invalid('name', '1 to 200 characters, no control characters');
        const expires = req.body.expires_at ?? null;
        if (expires !== null && Date.parse(expires) <= ctx.now)
          invalid('expires_at', 'in the future and no later than the longest key lifetime');
        if (state.labWorkers.length >= MAX_WORKERS)
          problem('conflict', `at most ${MAX_WORKERS} lab worker keys are kept`);
        const worker: S.LabWorkerView = {
          id: ids.next('lbw'),
          name,
          created_at: iso(ctx.now),
          created_by: req.principal.id,
          expires_at: expires ?? iso(ctx.now + DEFAULT_KEY_LIFETIME_MS),
          last_used_at: null,
          revoked_at: null,
        };
        state.labWorkers.push(worker);
        return {
          status: 201,
          body: {
            worker,
            // The server's shape (`rshl_<id>_<43 characters>`), with no secret in it.
            token: `rshl_${worker.id.slice(4)}_${fakeSha256(`lab-key:${worker.id}`).slice(0, 43)}`,
          },
        };
      },

      revokeLabWorker: (req) => {
        const i = state.labWorkers.findIndex((w) => w.id === req.path.id);
        const worker = state.labWorkers[i];
        if (!worker) problem('not_found', 'no such lab worker');
        if (worker.revoked_at) problem('conflict', 'the key is already revoked');
        state.labWorkers[i] = { ...worker, revoked_at: iso(ctx.now) };
        return { status: 204, body: undefined };
      },

      deleteCorpusSet: (req) => {
        const wanted = (name: string, version: number) =>
          name === req.path.set &&
          (req.query.version === undefined ||
            req.query.version === null ||
            req.query.version === version);
        if (!state.corpora.some((c) => wanted(c.set, c.version)))
          problem('not_found', 'no such probe set');
        const used = state.labJobs.some(
          (j) =>
            isOpen(j) &&
            (j.spec.kind === 'score' || j.spec.kind === 'drift') &&
            (j.spec.corpora ?? []).some((c) => wanted(c.set, c.version)),
        );
        if (used)
          problem('in_use', 'a queued or running measurement uses it: wait for it, or cancel it');
        state.corpora = state.corpora.filter((c) => !wanted(c.set, c.version));
        return { status: 204, body: undefined };
      },

      setDecoyVulnPacks: (req) => {
        const rec = state.decoys.get(req.path.id);
        if (!rec) problem('not_found', 'no such decoy');
        checkIfMatch(req, etagFor(`decoy:${rec.world.id}`, rec.revision));
        const body = req.body;
        if (body.profiles.length === 0 || body.profiles.length > 64)
          invalid('profiles', '1 to 64 bindings');
        const reason = body.reason?.trim() || null;
        if (reason && reason.length > 1000) invalid('reason', 'at most 1000 characters');
        const seen = new Set<string>();
        let packs = rec.packs;
        body.profiles.forEach((b, i) => {
          if (seen.has(b.profile)) invalid(`profiles.${i}.profile`, 'listed twice');
          seen.add(b.profile);
          if (b.profile !== rec.profile)
            invalid(`profiles.${i}.profile`, 'this version is not bound to the decoy');
          const bundle = state.versions.get(b.profile)?.registry ?? null;
          const listed = new Set<string>();
          b.vuln_packs.forEach((p, j) => {
            const path = `profiles.${i}.vuln_packs.${j}`;
            if (p.length === 0 || p.length > 128) invalid(path, '1 to 128 characters');
            if (listed.has(p)) invalid(path, 'listed twice');
            listed.add(p);
          });
          if (b.vuln_packs.length > 0 && !bundle)
            problem(
              'policy_violation',
              `the profile registry does not know ${b.profile}: its packs cannot be checked`,
            );
          b.vuln_packs.forEach((p, j) => {
            if (!bundle?.packs.includes(p))
              invalid(
                `profiles.${i}.vuln_packs.${j}`,
                `${b.profile} has no pack \`${p.slice(0, 128)}\``,
              );
          });
          packs = [...b.vuln_packs];
        });
        if (rec.lifecycle === 'burned' && packs.length > rec.packs.length)
          problem(
            'policy_violation',
            'a burned decoy is not given new packs: rotate it first (illustrative desired-state rule)',
          );
        rec.packs = packs;
        rec.revision += 1;
        rec.updated = ctx.now;
        rec.updatedBy = req.principal?.id ?? 'unknown';
        const decoy = decoyView(rec);
        const deployed = rec.lifecycle === 'active' || rec.lifecycle === 'paused';
        return {
          status: 200,
          etag: decoy.meta.etag,
          body: {
            decoy,
            publication: deployed
              ? {
                  generation: 100 + rec.revision,
                  issued_at: iso(ctx.now),
                  issued_by: rec.updatedBy,
                  key_id: 'desired-state-2026',
                  audiences: ['farm'],
                }
              : null,
            publication_error: null,
          },
        };
      },
    },
  };
});
