import { ArrowRight, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router';
import { isAccepted, isApiError } from '@/api';
import type * as S from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  CopyButton,
  Dialog,
  ErrorState,
  Field,
  SkeletonText,
  Textarea,
  describeError,
  useToast,
} from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { useNowTicking } from '@/app/time';
import { ChannelBadge, GateBadge, SignatureBadge } from './badges';
import { usePromote, useProfileVersion } from './data';
import styles from './profiles.module.css';
import { paths } from '@/app/paths';

type Forward = 'canary' | 'fleet';

const NEXT: Partial<Record<S.ReleaseChannel, Forward>> = {
  development: 'canary',
  canary: 'fleet',
};

const STAGES: { channel: S.ReleaseChannel; title: string; hint: string }[] = [
  { channel: 'development', title: 'Development', hint: 'Built and measured in the lab.' },
  { channel: 'canary', title: 'Canary', hint: 'Runs on canary decoys.' },
  { channel: 'fleet', title: 'Fleet', hint: 'Runs on the fleet.' },
];

const REASON_MAX = 1000;
const COMMENT_MAX = 500;

function versionOf(ref: string): string {
  const at = ref.indexOf('@');
  return at < 0 ? ref : ref.slice(at + 1);
}

/** What the fidelity gate says about a version, as the registry records it. */
export interface GateCheck {
  /** Never overridable: the API refuses whatever the role. */
  hard: string[];
  /** A two-person gate override can bypass these. */
  soft: string[];
}

/**
 * The gate result shown before a promotion is filed. It mirrors the API's rules (a rejected
 * signature or a digest mismatch is final; a gate that has not passed, a signature that is not
 * verified or a bundle the registry does not know need an override); the API decides.
 */
export function gateCheck(
  summary: S.VersionSummary | undefined,
  score: S.VersionScore | undefined,
): GateCheck {
  const hard: string[] = [];
  const soft: string[] = [];
  const signature = summary?.signature ?? score?.signature?.status ?? null;
  const gate = summary?.gate ?? score?.gate?.status ?? null;
  const reasons = score?.gate?.reasons ?? [];
  const why = reasons.length > 0 ? `: ${reasons.join('; ')}` : '.';
  if (signature === 'rejected')
    hard.push('The bundle signature does not verify: the bundle is refused everywhere.');
  if (summary?.digest_matches === false)
    hard.push('The registry’s bundle digest differs from the registered one.');
  // The registry gives a signature status for every bundle it knows, `absent` when there is
  // none: nothing at all is a bundle it says nothing of, which is not the same as unsigned.
  if (signature === null) {
    soft.push(`The gate and the signature of this bundle are not known${why}`);
    return { hard, soft };
  }
  if (gate !== 'passed')
    soft.push(
      gate === 'failed'
        ? `The fidelity gate failed${why}`
        : `The fidelity gate has not been measured${why}`,
    );
  if (signature === 'unverified')
    soft.push('The bundle is signed, but no verifier is configured for its key.');
  if (signature === 'absent') soft.push('The bundle is not signed.');
  return { hard, soft };
}

function GateList({ check }: { check: GateCheck }) {
  if (check.hard.length === 0 && check.soft.length === 0)
    return (
      <p className={styles.success}>
        Gate passed and signature verified: nothing blocks this promotion.
      </p>
    );
  return (
    <div className={check.hard.length > 0 ? styles.danger : styles.warning}>
      <p>What blocks this promotion:</p>
      <ul className={styles.list}>
        {[...check.hard, ...check.soft].map((b) => (
          <li key={b}>{b}</li>
        ))}
      </ul>
    </div>
  );
}

/** Explains a refusal of `promoteProfileVersion` in the words of the release pipeline. */
function refusal(err: unknown): string {
  if (!isApiError(err)) return describeError(err);
  switch (err.code) {
    case 'precondition_failed':
      return 'The version changed since its gate result was shown (another promotion, or a new measurement). It was reloaded: check the gate result again.';
    case 'policy_violation':
      return `The release pipeline refused the promotion. ${err.detail ?? ''}`.trim();
    case 'self_approval_forbidden':
      return 'You requested this override: a second person must approve and execute it.';
    case 'approval_expired':
      return 'This override request has expired. Request a new one.';
    case 'approval_stale':
      return 'The version or its gate result changed since the override was requested: what it bypasses is no longer what was reviewed. Request a new one.';
    case 'approval_already_executed':
      return 'This override was already executed.';
    case 'approval_not_pending':
      return 'This override is no longer pending.';
    case 'human_required':
      return 'A gate override must be approved by a person, not a service account.';
    default:
      return describeError(err);
  }
}

function overrideLink(name: string, o: S.GateOverride): string {
  const path = paths.profileOverride(name, versionOf(o.version), o.to, o.id);
  return typeof window === 'undefined' ? path : `${window.location.origin}${path}`;
}

/**
 * The latest gate override of a version, and where it stands: who asked, who approved, what it
 * bypassed. A request past its expiry is no longer waiting for anyone.
 */
function LatestOverride({ name, override }: { name: string; override: S.GateOverride }) {
  const now = useNowTicking();
  const expired = override.status === 'pending' && Date.parse(override.expires_at) <= now;
  const bypassed = override.blockers.join('; ');
  return (
    <p
      className={override.status === 'executed' ? styles.warning : styles.muted}
      aria-label={`Latest gate override of ${override.version}`}
    >
      {override.status === 'executed' ? (
        <>
          Promoted to {override.to} with a gate override: requested by {override.requested_by} (“
          {override.reason}”), approved by {override.approved_by ?? 'a second person'}. It bypassed:{' '}
          {bypassed}.
        </>
      ) : override.status === 'failed' ? (
        <>
          The override requested by {override.requested_by} failed when executed: nothing was
          promoted by it.
        </>
      ) : expired ? (
        <>
          The override requested by {override.requested_by} expired on{' '}
          {formatTimestamp(override.expires_at)}: nothing was promoted by it.
        </>
      ) : (
        <>
          Gate override to {override.to} requested by {override.requested_by}, waiting for a second
          person until {formatTimestamp(override.expires_at)}.{' '}
          <Link
            to={paths.profileOverride(name, versionOf(override.version), override.to, override.id)}
          >
            Review it
          </Link>
        </>
      )}
    </p>
  );
}

/** The pending override record, as the API returned it (202). */
function PendingOverride({ name, override }: { name: string; override: S.GateOverride }) {
  const link = overrideLink(name, override);
  return (
    <div className={styles.notice} role="status">
      <p>
        Gate override <span className="mono">{override.id}</span> requested by{' '}
        {override.requested_by}. A second person must approve and execute it before{' '}
        {formatTimestamp(override.expires_at)}.
      </p>
      <p>Reason given: “{override.reason}”</p>
      <p>It bypasses:</p>
      <ul className={styles.list}>
        {override.blockers.map((b) => (
          <li key={b}>{b}</li>
        ))}
      </ul>
      <p className={styles.row}>
        <span>Share this link with the second person:</span>
        <span className="mono">
          {paths.profileOverride(name, versionOf(override.version), override.to, override.id)}
        </span>
        <CopyButton value={link} label="Copy the override link" />
      </p>
    </div>
  );
}

interface Target {
  ref: S.ProfileRef;
  from: S.ReleaseChannel;
  to: Forward;
}

/**
 * Promotion of one version, one step forward. The gate result is shown before anything is filed:
 * a final refusal (rejected signature, digest mismatch) offers no control; a gate the version
 * has not passed offers a two-person override to a role that holds it, never a bypass.
 */
function PromoteDialog({
  name,
  target,
  check,
  onClose,
}: {
  name: string;
  target: Target;
  check: GateCheck;
  onClose: () => void;
}) {
  const promote = usePromote();
  const access = useOperationAccess('promoteProfileVersion');
  const version = useProfileVersion(target.ref);
  const toast = useToast();
  const [reason, setReason] = useState('');
  const [pending, setPending] = useState<S.GateOverride | null>(null);
  const etag = version.data?.etag ?? version.data?.body.meta.etag ?? null;
  const blocked = check.hard.length > 0;
  const needsOverride = !blocked && check.soft.length > 0;
  const reasonValid = reason.trim().length >= 1 && reason.length <= REASON_MAX;
  const err = promote.error;
  const conflictId = isApiError(err) && err.code === 'conflict' ? err.approvalId : null;

  const submit = async () => {
    if (!etag || blocked || !access.allowed) return;
    if (needsOverride && !reasonValid) return;
    try {
      const r = await promote.mutateAsync({
        path: { id: target.ref },
        ifMatch: etag,
        body: {
          channel: target.to,
          override: needsOverride ? { reason: reason.trim() } : null,
        },
      });
      if (isAccepted(r) && r.body.gate_override) {
        setPending(r.body.gate_override);
        return;
      }
      toast.show({
        title: `${target.ref} promoted to ${target.to}`,
        description:
          'The registry records the new channel; decoys follow with the next publication.',
        tone: 'success',
      });
      onClose();
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) void version.refetch();
    }
  };

  const title = `Promote ${target.ref} to ${target.to}?`;
  const footer = pending ? (
    <Button variant="primary" onClick={onClose}>
      Done
    </Button>
  ) : blocked ? (
    <Button onClick={onClose}>Close</Button>
  ) : (
    <>
      <Button variant="ghost" onClick={onClose}>
        Cancel
      </Button>
      <Button
        variant={needsOverride ? 'danger' : 'primary'}
        disabled={!access.allowed || !etag || (needsOverride && !reasonValid)}
        title={
          !access.allowed
            ? access.reason
            : !etag
              ? 'The version’s current revision could not be read'
              : undefined
        }
        loading={promote.isPending}
        onClick={() => void submit()}
      >
        {needsOverride ? 'Request gate override' : `Promote to ${target.to}`}
      </Button>
    </>
  );

  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={`From ${target.from} to ${target.to}. Promotion moves one step forward; the decision is audited.`}
      footer={footer}
    >
      <div className={styles.form}>
        <GateList check={check} />
        {version.isPending ? (
          <SkeletonText lines={1} />
        ) : version.isError ? (
          <ErrorState error={version.error} compact onRetry={() => void version.refetch()} />
        ) : (
          <p className={styles.muted}>
            Registered bundle <span className="mono">{version.data.body.spec.bundle_sha256}</span>,
            revision {version.data.body.meta.revision}
            {version.data.body.spec.signed_by
              ? `, signed by ${version.data.body.spec.signed_by}`
              : ''}
            .
          </p>
        )}
        {blocked && (
          <p className={styles.danger} role="alert">
            This version cannot be promoted: these problems are final, and no override or role
            bypasses them. Build and register a new version.
          </p>
        )}
        {needsOverride && !pending && (
          <>
            <p className={styles.warning}>
              The gate refuses this promotion. A gate override needs two different people who both
              hold <span className="mono">deception.manage</span>: you file the request with a
              reason, and a second person reviews what it bypasses and executes it. Service accounts
              cannot. Nothing changes until then.
            </p>
            <Field
              label="Why the gate must be overridden"
              hint={`Shown to the second person and audited (at most ${formatInt(REASON_MAX)} characters).`}
            >
              <Textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={3}
                maxLength={REASON_MAX}
                disabled={!access.allowed}
              />
            </Field>
          </>
        )}
        {pending && <PendingOverride name={name} override={pending} />}
        {err && !pending && (
          <div className={styles.danger} role="alert">
            <p>{refusal(err)}</p>
            {isApiError(err) && err.fieldErrors.length > 0 && (
              <ul className={styles.list}>
                {err.fieldErrors.map((f) => (
                  <li key={`${f.field}:${f.message}`}>{f.message}</li>
                ))}
              </ul>
            )}
            {conflictId && (
              <p>
                An override for this promotion is already pending:{' '}
                <Link
                  to={paths.profileOverride(name, versionOf(target.ref), target.to, conflictId)}
                >
                  open request {conflictId}
                </Link>
                .
              </p>
            )}
          </div>
        )}
      </div>
    </Dialog>
  );
}

/** What the second person is asked to approve: who asked, why, what it bypasses, until when. */
function AskedOverride({
  request,
  override,
}: {
  request: string;
  override: S.GateOverride | null;
}) {
  const now = useNowTicking();
  if (!override)
    return (
      <p className={styles.warning}>
        This is not the version’s latest override request, so its reason cannot be shown here.{' '}
        <Link to={paths.approval(request)}>Read it on its approval</Link> before you approve it.
      </p>
    );
  const over =
    override.status === 'executed'
      ? 'It was already executed.'
      : override.status === 'failed'
        ? 'It failed when executed.'
        : Date.parse(override.expires_at) <= now
          ? 'It has expired.'
          : `It expires on ${formatTimestamp(override.expires_at)}.`;
  return (
    <div className={styles.notice} role="group" aria-label="The request">
      <p>
        Requested by {override.requested_by} on {formatTimestamp(override.requested_at)}: “
        {override.reason}”. {over}
      </p>
      <p>It was filed to bypass:</p>
      <ul className={styles.list}>
        {override.blockers.map((b) => (
          <li key={b}>{b}</li>
        ))}
      </ul>
    </div>
  );
}

/**
 * The second person's view of a pending gate override (from the shared link): the request and
 * its reason, what blocks the version today, a comment, and "Approve and promote". The API
 * refuses the requester, a stale request (version or gate result changed) and an expired one.
 */
function ExecuteOverride({
  name,
  request,
  version,
  to,
  check,
  record,
  onDone,
}: {
  name: string;
  request: string;
  version: string;
  to: Forward;
  check: GateCheck;
  /** The version's latest override, when it is the one asked about. */
  record: S.GateOverride | null;
  onDone: () => void;
}) {
  const ref = `${name}@${version}`;
  const promote = usePromote();
  const access = useOperationAccess('promoteProfileVersion');
  const current = useProfileVersion(ref);
  const toast = useToast();
  const [comment, setComment] = useState('');
  const etag = current.data?.etag ?? current.data?.body.meta.etag ?? null;

  const execute = async () => {
    if (!etag || !access.allowed) return;
    try {
      await promote.mutateAsync({
        path: { id: ref },
        ifMatch: etag,
        body: { channel: to, override: { request, comment: comment.trim() || null } },
      });
      toast.show({
        title: `${ref} promoted to ${to}`,
        description: `Gate override ${request} executed.`,
        tone: 'success',
      });
      onDone();
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) void current.refetch();
    }
  };

  return (
    <Card
      title={`Gate override ${request}`}
      subtitle={`Promote ${ref} to ${to}: a second person approves and executes it.`}
      actions={<ShieldAlert size={16} aria-hidden="true" />}
    >
      <div className={styles.form}>
        <AskedOverride request={request} override={record} />
        <GateList check={check} />
        {check.hard.length > 0 && (
          <p className={styles.danger}>
            These problems are final: the API refuses this promotion even with an override.
          </p>
        )}
        <Field label="Comment (optional)" hint={`Audited, at most ${COMMENT_MAX} characters.`}>
          <Textarea
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            rows={2}
            maxLength={COMMENT_MAX}
            disabled={!access.allowed}
          />
        </Field>
        <div className={styles.row}>
          <Button
            variant="danger"
            disabled={!access.allowed || !etag}
            title={
              !access.allowed ? access.reason : !etag ? 'The version could not be read' : undefined
            }
            loading={promote.isPending}
            onClick={() => void execute()}
          >
            Approve and promote
          </Button>
          <Button variant="ghost" onClick={onDone}>
            Dismiss
          </Button>
        </div>
        {current.isError && <ErrorState error={current.error} compact />}
        {promote.error && (
          <div className={styles.danger} role="alert">
            <p>{refusal(promote.error)}</p>
            {isApiError(promote.error) && promote.error.fieldErrors.length > 0 && (
              <ul className={styles.list}>
                {promote.error.fieldErrors.map((f) => (
                  <li key={`${f.field}:${f.message}`}>{f.message}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </Card>
  );
}

interface Row {
  ref: S.ProfileRef;
  version: string;
  channel: S.ReleaseChannel | null;
  summary: S.VersionSummary | undefined;
  score: S.VersionScore | undefined;
}

function rowsOf(scorecard: S.ProfileScorecard, profile: S.ProfileSummary | null): Row[] {
  const refs = new Set<string>([
    ...(profile?.versions ?? []).map((v) => v.profile),
    ...scorecard.versions.map((v) => v.profile),
  ]);
  return [...refs].map((ref) => {
    const summary = profile?.versions.find((v) => v.profile === ref);
    const score = scorecard.versions.find((v) => v.profile === ref);
    return {
      ref,
      version: versionOf(ref),
      channel: summary ? (summary.channel ?? null) : (score?.channel ?? null),
      summary,
      score,
    };
  });
}

function VersionCard({
  row,
  name,
  onPromote,
}: {
  row: Row;
  name: string;
  onPromote: (t: Target) => void;
}) {
  const access = useOperationAccess('promoteProfileVersion');
  const next = row.channel ? NEXT[row.channel] : undefined;
  const check = gateCheck(row.summary, row.score);
  const signature = row.summary?.signature ?? row.score?.signature?.status ?? null;
  const gate = row.summary?.gate ?? row.score?.gate?.status ?? null;
  const override = row.summary?.gate_override ?? row.score?.gate_override ?? null;
  return (
    <li className={styles.version} aria-label={row.ref}>
      <span className={styles.versionTitle}>
        <Link to={paths.profile(name, 'scorecard', row.version)} className="mono">
          {row.version}
        </Link>
      </span>
      <span className={styles.row}>
        <GateBadge status={gate} />
        <SignatureBadge status={signature} />
        {row.summary?.digest_matches === false && <Badge tone="danger">Digest mismatch</Badge>}
        {row.summary && <Badge>{formatInt(row.summary.decoys)} decoys</Badge>}
      </span>
      {override && <LatestOverride name={name} override={override} />}
      {next && (
        <Button
          size="sm"
          icon={<ArrowRight size={14} aria-hidden="true" />}
          disabled={!access.allowed}
          title={!access.allowed ? access.reason : undefined}
          onClick={() => row.channel && onPromote({ ref: row.ref, from: row.channel, to: next })}
        >
          {check.hard.length > 0
            ? `Promote to ${next} (blocked)`
            : check.soft.length > 0
              ? `Promote to ${next} (gate not passed)`
              : `Promote to ${next}`}
          {/* The name starts with what is shown, and says which version. */}
          <span className="visually-hidden">: {row.ref}</span>
        </Button>
      )}
    </li>
  );
}

/**
 * Release pipeline of a profile (W4): development → canary → fleet, one step at a time through
 * `promoteProfileVersion`. Withdrawn versions and bundles only in the registry are listed apart.
 */
export function ReleaseTab({
  name,
  scorecard,
  profile,
}: {
  name: string;
  scorecard: S.ProfileScorecard;
  profile: S.ProfileSummary | null;
}) {
  const [request] = useSearchParamState('override', '');
  const [versionParam] = useSearchParamState('version', '');
  const [toParam] = useSearchParamState('to', '');
  const setParams = useSetSearchParams();
  const [target, setTarget] = useState<Target | null>(null);
  const rows = rowsOf(scorecard, profile);
  const byChannel = (c: S.ReleaseChannel | null) => rows.filter((r) => r.channel === c);
  const executeTo: Forward | null = toParam === 'canary' || toParam === 'fleet' ? toParam : null;
  const executeRow = rows.find((r) => r.version === versionParam);

  return (
    <div className={styles.panel}>
      {request && executeTo && versionParam && (
        <ExecuteOverride
          name={name}
          request={request}
          version={versionParam}
          to={executeTo}
          check={gateCheck(executeRow?.summary, executeRow?.score)}
          record={
            [executeRow?.summary?.gate_override, executeRow?.score?.gate_override].find(
              (o) => o?.id === request,
            ) ?? null
          }
          onDone={() => setParams({ override: null, to: null }, false)}
        />
      )}
      <ol className={styles.pipeline} aria-label="Release pipeline">
        {STAGES.map((stage) => {
          const list = byChannel(stage.channel);
          return (
            <li key={stage.channel}>
              <section className={styles.stage} aria-label={`${stage.title} channel`}>
                <h2>
                  <ChannelBadge channel={stage.channel} /> {stage.title}
                </h2>
                <p className={styles.muted}>{stage.hint}</p>
                {list.length === 0 ? (
                  <p className={styles.muted}>No version on this channel.</p>
                ) : (
                  <ul className={styles.list}>
                    {list.map((r) => (
                      <VersionCard key={r.ref} row={r} name={name} onPromote={setTarget} />
                    ))}
                  </ul>
                )}
              </section>
            </li>
          );
        })}
      </ol>
      {byChannel('withdrawn').length > 0 && (
        <section aria-label="Withdrawn versions">
          <h2>Withdrawn</h2>
          <ul className={styles.list}>
            {byChannel('withdrawn').map((r) => (
              <VersionCard key={r.ref} row={r} name={name} onPromote={setTarget} />
            ))}
          </ul>
        </section>
      )}
      {byChannel(null).length > 0 && (
        <section aria-label="Versions in the registry only">
          <h2>In the registry only</h2>
          <p className={styles.muted}>
            Bundles the profile registry holds that are not registered for deployment (the fleet
            module registers them).
          </p>
          <ul className={styles.list}>
            {byChannel(null).map((r) => (
              <VersionCard key={r.ref} row={r} name={name} onPromote={setTarget} />
            ))}
          </ul>
        </section>
      )}
      {target && (
        <PromoteDialog
          name={name}
          target={target}
          check={gateCheck(
            rows.find((r) => r.ref === target.ref)?.summary,
            rows.find((r) => r.ref === target.ref)?.score,
          )}
          onClose={() => setTarget(null)}
        />
      )}
    </div>
  );
}
