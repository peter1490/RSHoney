/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `approvals` API module, following `crates/rsh-api/src/authz/approvals.rs`:
 *
 * - A person holding the kind's permission (direct or two-person) requests a change; it is bound
 *   to the object's current revision and expires (`ttl_seconds`, default one day, at most seven).
 * - A different person holding the permission approves or rejects (`self_approval_forbidden`
 *   for the requester). Pending or approved requests past expiry read `expired`.
 * - Only the requester cancels (`not_owner`), while it is pending or approved.
 * - The requester or the approver executes it once, before expiry. When the object changed
 *   since the request (another executed request on the same object, or a seeded stale one) the
 *   request ends `failed` and the call answers 409 `approval_stale`.
 *
 * The objects (decoys, kill switches) belong to the fleet module's mock: seeded requests name the
 * world's decoys and kill switches (`World.killSwitches`, `World.approvals`), so a request's
 * object opens in Fleet and a kill switch's release approval opens here. This mock keeps its own
 * revision counter per object, bumped by each executed request.
 */

import { decidePermission } from '@/api/access';
import {
  etagFor,
  fakeSha256,
  iso,
  listPage,
  MockProblem,
  problem,
  typedId,
  type ListSpec,
  type MockContext,
  type MockHandlers,
  type MockPrincipal,
} from '@/api/mock/kit';
import { HOSTILE } from '@/api/mock/hostile';
import { whoAmIFor } from '@/api/mock/mockTransport';
import type * as S from '@/api/schemas';
import { hashString } from '@/lib/random';
import type { AuditTrail } from './adminMock';
import { APPROVAL_CATALOG } from './catalog';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** `approval_ttl` and `approval_max_ttl` defaults of the API configuration (crates/rsh-api/src/config.rs). */
export const APPROVAL_TTL_SECONDS = 86_400;
export const APPROVAL_MAX_TTL_SECONDS = 7 * 86_400;

const DECOY_ID = /^dcy_[0-7][0-9a-hjkmnp-tv-z]{25}$/;
const KILL_SWITCH_ID = /^ksw_[0-7][0-9a-hjkmnp-tv-z]{25}$/;

/**
 * The permission both persons must hold for a kind (`ApprovalKind::permission`). Keyed by string
 * so kinds the API adds (credential validity checks, artifact sharing, profile gate overrides,
 * feed publication, disclosures, administrative changes) are known before the contract is
 * regenerated.
 */
const KIND_PERMISSION: Readonly<Record<string, S.Permission>> = {
  'decoy.exposure': 'decoys.expose',
  'killswitch.release': 'decoys.expose',
  'decoy.egress_policy': 'policy.change',
  'decoy.twin_policy': 'policy.change',
  'credentials.validity_check': 'credentials.cleartext',
  'artifact.sharing': 'evidence.download',
  'profile.gate_override': 'deception.manage',
  'feed.external_publication': 'feeds.publish',
  'intel.disclosure': 'intel.write',
  'admin.sso_change': 'admin.manage',
  'admin.retention_below_floor': 'admin.manage',
  'admin.audit_forwarding_off': 'admin.manage',
  'admin.legal_hold_release': 'admin.manage',
};

export function approvalPermission(kind: S.ApprovalKind | string): S.Permission {
  return KIND_PERMISSION[kind] ?? 'admin.manage';
}

/** A stored request (the API's `ApprovalRequest`) with its revision. */
interface Stored {
  request: Omit<S.ApprovalView, 'effective_status' | 'etag' | 'revision'>;
  revision: number;
}

function effectiveStatus(r: Stored['request'], now: number): S.ApprovalStatus {
  if ((r.status === 'pending' || r.status === 'approved') && now >= Date.parse(r.expires_at))
    return 'expired';
  return r.status;
}

const SPEC: ListSpec<S.ApprovalView> = {
  catalog: APPROVAL_CATALOG,
  fields: {
    id: (a) => a.id,
    kind: (a) => a.kind,
    object_id: (a) => a.object_id,
    status: (a) => a.status,
    requested_by: (a) => a.requested_by,
    decided_by: (a) => a.decided_by ?? null,
    requested_at: (a) => a.requested_at,
    expires_at: (a) => a.expires_at,
    reason: (a) => a.reason,
    summary: (a) => a.summary,
  },
  freeText: (a) => [a.reason, a.summary],
  id: (a) => a.id,
};

function invalidField(field: string, message: string): never {
  problem('validation_failed', message, { errors: [{ location: 'body', field, message }] });
}

export interface ApprovalsMock {
  handlers: MockHandlers;
  catalogs: { listApprovals: S.FieldCatalog };
}

export function approvalsMock(ctx: MockContext, audit?: AuditTrail): ApprovalsMock {
  const rng = ctx.rng('admin-approvals');
  const store = new Map<string, Stored>();
  const revisions = new Map<string, number>();

  /** Current revision of an object (deterministic start, bumped by executions). */
  const revisionOf = (objectId: string) =>
    revisions.get(objectId) ?? 1 + (hashString(`object:${objectId}`) % 5);

  const view = (s: Stored): S.ApprovalView => ({
    ...s.request,
    effective_status: effectiveStatus(s.request, ctx.now),
    revision: s.revision,
    etag: etagFor(s.request.id, s.revision),
  });

  const save = (request: Stored['request'], revision: number) => {
    const s: Stored = { request, revision };
    store.set(request.id, s);
    return s;
  };

  const load = (id: string) => {
    const s = store.get(id);
    if (!s) problem('not_found', 'no such approval request');
    return s;
  };

  const authorise = (principal: MockPrincipal | null, kind: S.ApprovalKind) => {
    const permission = approvalPermission(kind);
    const who = principal ? whoAmIFor(principal, ctx.now) : null;
    if (!decidePermission(who, permission, ctx.now).allowed)
      problem('forbidden', `this kind of change needs ${permission}`, {
        requiredPermission: permission,
      });
    return principal?.id ?? 'unknown';
  };

  /** Writes the audit record of a step (the API audits every step before committing it). */
  const record = (
    principal: MockPrincipal | null,
    action: string,
    route: string,
    r: { id: string; kind: S.ApprovalKind },
    extra: { status?: number; outcome?: S.AuditOutcome; error?: string } = {},
  ) => {
    const permission = approvalPermission(r.kind);
    const who = principal ? whoAmIFor(principal, ctx.now) : null;
    const mode = decidePermission(who, permission, ctx.now).mode ?? undefined;
    audit?.append({
      action,
      route,
      principal,
      permission,
      ...(mode ? { mode } : {}),
      object: { kind: 'approval', id: r.id },
      approval: r.id,
      ...extra,
    });
  };

  /** Validates a change against its object, as the fleet executors do (`prepare`). */
  const prepare = (
    kind: S.ApprovalKind,
    objectId: string,
    change: Record<string, unknown> | null | undefined,
  ): { change: Record<string, unknown>; summary: string } => {
    if (kind === 'killswitch.release') {
      // The object `generation` publishes past what the nodes hold after a restore.
      if (objectId === 'generation')
        return {
          change: {},
          summary:
            'after a restore of the control plane: publish past what the nodes have. Kill ' +
            'switches engaged after the restored backup and not engaged again are released.',
        };
      if (!KILL_SWITCH_ID.test(objectId)) problem('not_found', 'no such kill switch');
      // The fleet mock holds the switch, which this mock cannot read when the request is filed:
      // the choice to keep decoys paused is carried, what comes back is not listed.
      const keep = change?.['keep_paused'];
      return {
        change: keep ? { keep_paused: keep } : {},
        summary: `release kill switch ${objectId} (decoy)`,
      };
    }
    const c = change ?? {};
    // The organisation's internal ranges are changed by the same kind of request.
    if (kind === 'decoy.exposure' && objectId === 'internal_ranges') {
      const ranges = c['ranges'];
      if (!Array.isArray(ranges) || !ranges.every((r) => typeof r === 'string'))
        invalidField('change.ranges', 'expected {"ranges": ["address/prefix", …]}');
      return { change: { ranges }, summary: `set the internal ranges (${ranges.length})` };
    }
    if (!String(kind).startsWith('decoy.')) {
      // Kinds whose object lives in another module's mock: only its presence is checked here.
      if (objectId.trim() === '') problem('not_found', 'no such object');
      return { change: c, summary: `${String(kind)} on ${objectId}` };
    }
    // Decoys created at run time live in the fleet mock, which this mock cannot read: any
    // well-formed decoy identifier is accepted, the world's decoys are checked further.
    if (!DECOY_ID.test(objectId)) problem('not_found', 'no such decoy');
    const decoy = ctx.world.decoy(objectId);
    switch (kind) {
      case 'decoy.exposure': {
        const exposure = c['exposure'];
        // An Internet-facing decoy is widened by its addresses, profiles or group.
        const widened = ['addresses', 'profiles', 'sensor_group'].filter((k) => k in c);
        if (exposure === undefined && widened.length > 0)
          return { change: c, summary: `widen decoy ${objectId}: ${widened.join(', ')}` };
        if (typeof exposure !== 'string')
          invalidField('change', 'expected {"exposure": <exposure class>}');
        if (exposure !== 'external_unattributed' && exposure !== 'external_branded')
          problem(
            'policy_violation',
            'only internet-facing exposure needs approval; change it directly',
          );
        if (decoy && decoy.exposure === exposure)
          problem('policy_violation', 'the decoy already has this exposure');
        return { change: c, summary: `expose decoy ${objectId} as ${exposure}` };
      }
      case 'decoy.egress_policy': {
        const egress = c['egress'];
        if (typeof egress !== 'object' || egress === null || Array.isArray(egress))
          invalidField('change', 'expected {"egress": <egress policy>}');
        const mode = (egress as Record<string, unknown>)['mode'];
        return {
          change: { egress },
          summary: `change egress policy of decoy ${objectId} to ${typeof mode === 'string' ? mode : 'a new policy'}`,
        };
      }
      case 'decoy.twin_policy': {
        const twin = c['twin_policy'];
        if (typeof twin !== 'object' || twin === null || Array.isArray(twin))
          invalidField('change', 'expected {"twin_policy": <twin qualification policy>}');
        return {
          change: { twin_policy: twin },
          summary: `change twin policy of decoy ${objectId}`,
        };
      }
      default:
        // Not a decoy kind: handled above; kept so the switch stays total as kinds are added.
        return { change: c, summary: `${String(kind)} on ${objectId}` };
    }
  };

  // --- Seeded requests (fictional colleagues; relative to ctx.now) -------------------------

  const decoys = ctx.world.decoys;
  const decoyAt = (i: number) => decoys[i % Math.max(decoys.length, 1)]?.id ?? typedId(rng, 'dcy');
  // Kill-switch releases name the fleet's kill switches and carry the identifiers the fleet shows
  // (`World.killSwitches`, `World.approvals`).
  const approvalOf = (status: S.ApprovalStatus) =>
    ctx.world.approvals.find((a) => a.kind === 'killswitch.release' && a.status === status);
  const pendingRelease = approvalOf('approved');
  const executedRelease = approvalOf('executed');
  const killSwitch = pendingRelease?.objectId ?? typedId(rng, 'ksw');
  const seed = (
    kind: S.ApprovalKind,
    objectId: string,
    change: Record<string, unknown>,
    summary: string,
    reason: string,
    requestedBy: string,
    requestedAgo: number,
    ttl: number,
    status: S.ApprovalStatus,
    extra: Partial<Stored['request']> = {},
    staleBy = 0,
  ) => {
    const requestedAt = ctx.now - requestedAgo;
    const id = typedId(rng, 'apv');
    save(
      {
        id,
        kind,
        object_id: objectId,
        object_revision: revisionOf(objectId) - staleBy,
        change,
        change_digest: fakeSha256(`change:${id}:${JSON.stringify(change)}`),
        summary,
        reason,
        requested_by: requestedBy,
        requested_at: iso(requestedAt),
        expires_at: iso(requestedAt + ttl),
        status,
        ...extra,
      },
      status === 'pending' ? 1 : 2,
    );
  };
  const decided = (by: string, ago: number, comment?: string) => ({
    decided_by: by,
    decided_at: iso(ctx.now - ago),
    ...(comment !== undefined ? { decision_comment: comment } : {}),
  });

  const d0 = decoyAt(0);
  const d1 = decoyAt(3);
  const d2 = decoyAt(5);
  const d3 = decoyAt(7);
  seed(
    'decoy.exposure',
    d0,
    { exposure: 'external_unattributed' },
    `expose decoy ${d0} as external_unattributed`,
    'CHG-4411: expose the VPN decoy for the Q3 campaign',
    'dev-deception.lead',
    2 * HOUR,
    DAY,
    'pending',
  );
  seed(
    'decoy.egress_policy',
    d1,
    { egress: { mode: 'sinkhole' } },
    `change egress policy of decoy ${d1} to sinkhole`,
    `Sinkhole payload fetches ${HOSTILE.markup}`,
    'dev-second.admin',
    5 * HOUR,
    DAY,
    'pending',
  );
  seed(
    'decoy.twin_policy',
    d2,
    { twin_policy: { qualification: 'strict' } },
    `change twin policy of decoy ${d2}`,
    'Raise the twin qualification bar after the miss review',
    'dev-second.admin',
    9 * HOUR,
    DAY,
    'approved',
    decided('dev-soc.lead', 7 * HOUR, 'Checked against the lab corpus'),
    1,
  );
  seed(
    'killswitch.release',
    killSwitch,
    {},
    `release kill switch ${killSwitch} (decoy)`,
    'Containment verified; resume the decoy',
    'dev-deception.lead',
    3 * HOUR,
    DAY,
    'approved',
    {
      ...decided('dev-second.admin', 2 * HOUR),
      ...(pendingRelease ? { id: pendingRelease.id } : {}),
    },
  );
  if (executedRelease)
    seed(
      'killswitch.release',
      executedRelease.objectId,
      {},
      `release kill switch ${executedRelease.objectId} (sensor_group)`,
      'Provider maintenance finished; resume the sensor group',
      'dev-soc.lead',
      8 * DAY + 3 * HOUR,
      DAY,
      'executed',
      {
        ...decided('dev-second.admin', 8 * DAY + HOUR),
        executed_by: 'dev-second.admin',
        executed_at: iso(ctx.now - 8 * DAY),
        id: executedRelease.id,
      },
    );
  seed(
    'decoy.exposure',
    d3,
    { exposure: 'external_branded' },
    `expose decoy ${d3} as external_branded`,
    'Branded exposure for the partner exercise',
    'dev-deception.lead',
    4 * DAY,
    DAY,
    'executed',
    {
      ...decided('dev-second.admin', 4 * DAY - 2 * HOUR),
      executed_by: 'dev-deception.lead',
      executed_at: iso(ctx.now - 4 * DAY + 3 * HOUR),
    },
  );
  seed(
    'decoy.egress_policy',
    d0,
    { egress: { mode: 'allow' } },
    `change egress policy of decoy ${d0} to allow`,
    'Let the decoy fetch second-stage payloads',
    'dev-deception.lead',
    2 * DAY,
    DAY,
    'rejected',
    decided('dev-second.admin', 2 * DAY - HOUR, `Too broad. See ${HOSTILE.bidiFileName}`),
  );
  seed(
    'decoy.exposure',
    d1,
    { exposure: 'external_unattributed' },
    `expose decoy ${d1} as external_unattributed`,
    'Weekend experiment',
    'dev-soc.lead',
    3 * DAY,
    DAY,
    'pending',
  );
  seed(
    'decoy.twin_policy',
    d3,
    { twin_policy: { qualification: 'relaxed' } },
    `change twin policy of decoy ${d3}`,
    'Superseded by the new profile release',
    'dev-second.admin',
    6 * DAY,
    DAY,
    'cancelled',
  );
  seed(
    'decoy.egress_policy',
    d2,
    { egress: { mode: 'sinkhole' } },
    `change egress policy of decoy ${d2} to sinkhole`,
    'Contain outbound scans',
    'dev-soc.lead',
    5 * DAY,
    DAY,
    'failed',
    {
      ...decided('dev-second.admin', 5 * DAY - HOUR),
      executed_by: 'dev-soc.lead',
      executed_at: iso(ctx.now - 5 * DAY + 2 * HOUR),
      failure: 'approval_stale',
    },
  );

  const handlers: MockHandlers = {
    listApprovals: (req) =>
      listPage(
        req,
        [...store.values()].map((s) => view(s)),
        SPEC,
      ),

    getApproval: (req) => {
      const v = view(load(req.path.id));
      return { status: 200, body: v, etag: v.etag };
    },

    createApproval: (req) => {
      const body = req.body;
      const me = authorise(req.principal, body.kind);
      const reason = body.reason.trim();
      if (reason.length === 0 || [...reason].length > 1000)
        invalidField('reason', 'give a reason of 1 to 1000 characters');
      const ttl = body.ttl_seconds ?? APPROVAL_TTL_SECONDS;
      if (ttl <= 0 || ttl > APPROVAL_MAX_TTL_SECONDS)
        invalidField('ttl_seconds', `must be between 1 and ${APPROVAL_MAX_TTL_SECONDS}`);
      const prepared = prepare(body.kind, body.object_id, body.change);
      const id = typedId(rng, 'apv');
      const s = save(
        {
          id,
          kind: body.kind,
          object_id: body.object_id,
          object_revision: revisionOf(body.object_id),
          change: prepared.change,
          change_digest: fakeSha256(`change:${id}:${JSON.stringify(prepared.change)}`),
          summary: prepared.summary,
          reason,
          requested_by: me,
          requested_at: iso(ctx.now),
          expires_at: iso(ctx.now + ttl * 1000),
          status: 'pending',
        },
        1,
      );
      record(req.principal, 'createApproval', 'POST /api/v1/approvals', s.request, {
        status: 201,
      });
      const v = view(s);
      return { status: 201, body: v, etag: v.etag };
    },

    approveApproval: (req) => decide(req.path.id, req.principal, true, req.body.comment),
    rejectApproval: (req) => decide(req.path.id, req.principal, false, req.body.comment),

    cancelApproval: (req) => {
      const current = load(req.path.id);
      if (req.principal?.id !== current.request.requested_by)
        problem('not_owner', 'only the requester can cancel');
      if (current.request.status !== 'pending' && current.request.status !== 'approved')
        problem('approval_not_pending', 'the request is not pending', {
          approvalId: current.request.id,
        });
      const s = save({ ...current.request, status: 'cancelled' }, current.revision + 1);
      record(req.principal, 'cancelApproval', 'POST /api/v1/approvals/{id}/cancel', s.request);
      return { status: 200, body: view(s) };
    },

    executeApproval: (req) => {
      const current = load(req.path.id);
      const r = current.request;
      const me = authorise(req.principal, r.kind);
      if (me !== r.requested_by && me !== r.decided_by)
        problem('not_owner', 'only the requester or the approver can execute');
      const status = effectiveStatus(r, ctx.now);
      if (status === 'expired')
        problem('approval_expired', 'the request has expired', { approvalId: r.id });
      if (status === 'executing' || status === 'executed' || status === 'failed')
        problem('approval_already_executed', 'the request was already executed', {
          approvalId: r.id,
        });
      if (status !== 'approved')
        problem('approval_not_approved', 'the request is not approved yet', { approvalId: r.id });
      // The adapter may be gone since the request was approved.
      ctx.requireFor('executeApproval', r.kind);
      const claimed = { ...r, executed_by: me, executed_at: iso(ctx.now) };
      // A release is bound to the switch being engaged, not to its revision: the rest of the
      // record is bookkeeping.
      if (r.kind !== 'killswitch.release' && revisionOf(r.object_id) !== r.object_revision) {
        save({ ...claimed, status: 'failed', failure: 'approval_stale' }, current.revision + 2);
        record(req.principal, 'executeApproval', 'POST /api/v1/approvals/{id}/execute', r, {
          status: 409,
          outcome: 'failed',
          error: 'approval_stale',
        });
        problem('approval_stale', 'the object changed after the request; file a new request', {
          approvalId: r.id,
        });
      }
      try {
        ctx.executors.get(r.kind)?.(r, me);
      } catch (error) {
        if (error instanceof MockProblem)
          save({ ...claimed, status: 'failed', failure: error.code }, current.revision + 2);
        throw error;
      }
      revisions.set(r.object_id, revisionOf(r.object_id) + 1);
      const s = save({ ...claimed, status: 'executed' }, current.revision + 2);
      record(req.principal, 'executeApproval', 'POST /api/v1/approvals/{id}/execute', r);
      return { status: 200, body: view(s) };
    },
  };

  function decide(
    id: string,
    principal: MockPrincipal | null,
    approve: boolean,
    comment: string | null | undefined,
  ) {
    const current = load(id);
    const r = current.request;
    const me = authorise(principal, r.kind);
    if (me === r.requested_by)
      problem('self_approval_forbidden', 'the requester cannot decide their own request', {
        approvalId: r.id,
      });
    const status = effectiveStatus(r, ctx.now);
    if (status === 'expired')
      problem('approval_expired', 'the request has expired', { approvalId: r.id });
    if (status !== 'pending')
      problem('approval_not_pending', 'the request is not pending', { approvalId: r.id });
    const trimmed = comment?.trim();
    const s = save(
      {
        ...r,
        status: approve ? 'approved' : 'rejected',
        decided_by: me,
        decided_at: iso(ctx.now),
        ...(trimmed ? { decision_comment: [...trimmed].slice(0, 1000).join('') } : {}),
      },
      current.revision + 1,
    );
    const op = approve ? 'approve' : 'reject';
    record(principal, `${op}Approval`, `POST /api/v1/approvals/{id}/${op}`, r);
    return { status: 200 as const, body: view(s) };
  }

  return { handlers, catalogs: { listApprovals: APPROVAL_CATALOG } };
}
