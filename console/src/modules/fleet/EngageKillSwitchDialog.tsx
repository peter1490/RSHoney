import { useRef, useState } from 'react';
import { Link, useLocation } from 'react-router';
import { ANSWER_TIMEOUT_MS, mayHaveBeenDone, useInvalidateModules } from '@/api';
import { useOwnOverdueNotice } from '@/api/overdue';
import type { KillSwitch, KillSwitchScope } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  ChangeError,
  Dialog,
  Field,
  KeyValues,
  Select,
  Textarea,
  TextInput,
} from '@/components';
import { refreshInterval } from '@/domain/killStanding';
import { StaleWarning, SwitchProblems, useOutOfDate, Verdict } from '@/investigation';
import { formatInt } from '@/lib/format';
import { useOverdue } from '@/lib/hooks/useOverdue';
import {
  useDecoyLookup,
  useEngageKillSwitch,
  useFleetHealth,
  useKillSwitch,
  useSensorLookup,
  LOOKUP_LIMIT,
} from './data';
import { sensorGroups } from './placement';
import { PermissionLine, styles } from './ui';
import {
  KILL_SWITCH_SCOPES,
  SCOPE_EFFECT,
  SCOPE_LABEL,
  isExposedState,
  scopeNeedsTarget,
} from './vocab';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';

/** An affected object (`decoy:<id>`, `sensor:<id>`, `farm_node:<name>`) as a link. */
export function AffectedLink({ entry }: { entry: string }) {
  const location = useLocation();
  const [kind, id = ''] = entry.split(/:(.*)/s);
  const to =
    kind === 'decoy'
      ? paths.decoy(id)
      : kind === 'sensor'
        ? paths.sensor(id)
        : kind === 'farm_node'
          ? paths.farmNode(id)
          : null;
  const label = kind === 'farm_node' ? 'Farm node' : kind === 'sensor' ? 'Sensor' : 'Decoy';
  return to ? (
    <>
      {label} <Link to={withGlobalParams(to, location.search)}>{id}</Link>
    </>
  ) : (
    <span className="mono">{entry}</span>
  );
}

export interface EngageKillSwitchDialogProps {
  onClose: () => void;
  /** Scope and target proposed (a decoy page engages on its decoy). */
  initial?: { scope: KillSwitchScope; target?: string };
}

/**
 * Engages a kill switch (docs/05 §4: one person can always make the platform less exposed). The
 * dialog names the scope and its effect, asks for a reason, shows the caller's permission, and
 * after engagement the state it left: the objects it stopped. Releasing takes two people.
 */
export function EngageKillSwitchDialog({ onClose, initial }: EngageKillSwitchDialogProps) {
  const access = useOperationAccess('engageKillSwitch');
  // This dialog says itself when its request goes unanswered.
  useOwnOverdueNotice(['engageKillSwitch']);
  const engage = useEngageKillSwitch();
  const invalidate = useInvalidateModules();
  const decoys = useDecoyLookup();
  const sensors = useSensorLookup();
  const health = useFleetHealth();
  const [scope, setScope] = useState<KillSwitchScope>(initial?.scope ?? 'decoy');
  const [target, setTarget] = useState(initial?.target ?? '');
  const [reason, setReason] = useState('');
  const [engaged, setEngaged] = useState<{ k: KillSwitch; at: number } | null>(null);

  const exposed = (decoys.data?.items ?? []).filter(
    (d) => isExposedState(d.spec.lifecycle) || d.spec.lifecycle === 'approved',
  );
  const allSensors = sensors.data?.items ?? [];
  const groups = sensorGroups(allSensors);
  const reach = reachOf(scope, target, exposed, allSensors, {
    farmNodes: (health.data?.nodes ?? []).filter((n) => n.kind === 'farm_node').length,
    atLeast: (decoys.data?.items.length ?? 0) >= LOOKUP_LIMIT,
    read: !!decoys.data && !!sensors.data,
  });
  // No answer, a success that could not be read, a failure after the server took the request, or
  // a conflict (the server answers 409 only once the switch is recorded): it may be engaged.
  const unsure =
    engage.error !== null && (mayHaveBeenDone(engage.error) || engage.error.status === 409);
  const needsTarget = scopeNeedsTarget(scope);
  const ready = access.allowed && reason.trim().length > 0 && (!needsTarget || !!target.trim());
  // Sent and not answered: closing the dialog takes nothing back.
  const overdue = useOverdue(engage.isPending, ANSWER_TIMEOUT_MS);
  // Held here because `isPending` follows a moment later, after a second Enter.
  const sending = useRef(false);

  const submit = async () => {
    if (!ready || sending.current) return;
    sending.current = true;
    try {
      const res = await engage.mutateAsync({
        body: {
          scope,
          reason: reason.trim(),
          ...(needsTarget ? { target: target.trim() } : {}),
        },
      });
      setEngaged({ k: res.body, at: Date.now() });
    } catch (error) {
      // Shown from the mutation's error. It may be engaged: read the switches again.
      if (mayHaveBeenDone(error)) void invalidate(['fleet']);
    } finally {
      sending.current = false;
    }
  };

  if (engaged)
    return <Engaged key="engaged" initial={engaged.k} answeredAt={engaged.at} onClose={onClose} />;

  const targetControl = (() => {
    switch (scope) {
      case 'decoy':
        return (
          <Select
            value={target}
            onChange={setTarget}
            options={[
              { value: '', label: 'Choose a decoy' },
              ...exposed.map((d) => ({ value: d.id, label: d.spec.name ?? d.id })),
            ]}
          />
        );
      case 'sensor':
        return (
          <Select
            value={target}
            onChange={setTarget}
            options={[
              { value: '', label: 'Choose a sensor' },
              ...(sensors.data?.items ?? []).map((s) => ({ value: s.id, label: s.spec.name })),
            ]}
          />
        );
      case 'sensor_group':
        return (
          <Select
            value={target}
            onChange={setTarget}
            options={[
              { value: '', label: 'Choose a group' },
              ...groups.map((g) => ({ value: g, label: g })),
            ]}
          />
        );
      default:
        return (
          <TextInput
            value={target}
            mono
            placeholder="ses_…"
            onChange={(e) => setTarget(e.target.value)}
          />
        );
    }
  })();

  return (
    <Dialog
      open
      onClose={onClose}
      title="Engage a kill switch"
      description="Stops at once, without a second person. Releasing it takes two."
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {engage.isPending ? 'Close' : 'Cancel'}
          </Button>
          <Button
            variant="danger"
            disabled={!ready}
            title={access.allowed ? undefined : access.reason}
            loading={engage.isPending}
            keepFocus
            onClick={() => void submit()}
          >
            Engage
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <PermissionLine decision={access} />
        <Field label="Scope">
          <Select<KillSwitchScope>
            value={scope}
            onChange={(s) => {
              setScope(s);
              setTarget('');
            }}
            options={KILL_SWITCH_SCOPES.map((s) => ({ value: s, label: SCOPE_LABEL[s] }))}
          />
        </Field>
        {needsTarget && (
          <Field label={scope === 'session' ? 'Session identifier' : 'Target'}>
            {targetControl}
          </Field>
        )}
        <p className={styles.notice} style={{ margin: 0 }} aria-label="Effect">
          {SCOPE_EFFECT[scope]}
          {reach && ` ${reach}`}
        </p>
        <Field label="Reason (recorded in the audit log)" hint="1 to 1000 characters">
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={1000}
          />
        </Field>
        {engage.isPending &&
          (overdue ? (
            <Banner tone="danger" label="No answer yet">
              <span>
                <strong>No answer after {ANSWER_TIMEOUT_MS / 1000} seconds.</strong> The request was
                sent and may still take effect. Check the list of kill switches before engaging
                again.
              </span>
            </Banner>
          ) : (
            <p className={styles.notice} style={{ margin: 0 }} role="status">
              The request was sent and may still take effect: closing this does not cancel it.
            </p>
          ))}
        {unsure ? (
          <Banner tone="danger" label="Outcome unknown">
            <span>
              <strong>The switch may or may not have been engaged.</strong> Check the list of kill
              switches before trying again.
            </span>
            <span>{engage.error?.message}</span>
          </Banner>
        ) : (
          <ChangeError error={engage.error} label="Kill switch refused" />
        )}
      </form>
    </Dialog>
  );
}

/** What the chosen scope stops now, from what the console read; null when nothing is to count. */
function reachOf(
  scope: KillSwitchScope,
  target: string,
  exposed: readonly { id: string; spec: { sensor_group: string; addresses: string[] } }[],
  sensors: readonly { id: string; spec: { group: string; addresses: string[] } }[],
  read: { farmNodes: number; atLeast: boolean; read: boolean },
): string | null {
  if (scope === 'session' || scope === 'twin_farm') return null;
  if (scopeNeedsTarget(scope) && !target) return null;
  if (!read.read) return 'How much this would stop is not known yet.';
  const covered = sensors.filter((s) =>
    scope === 'global' ? true : scope === 'sensor' ? s.id === target : s.spec.group === target,
  );
  const addresses = new Set(covered.flatMap((s) => s.spec.addresses));
  const onSensor = (d: (typeof exposed)[number]) => d.spec.addresses.some((a) => addresses.has(a));
  const decoys =
    scope === 'global'
      ? exposed.length
      : scope === 'decoy'
        ? 1
        : exposed.filter(
            (d) => (scope === 'sensor_group' && d.spec.sensor_group === target) || onSensor(d),
          ).length;
  const bound = read.atLeast ? 'At least ' : '';
  const parts = [`${bound}${formatInt(decoys)} exposed decoys would stop answering.`];
  if (scope !== 'decoy')
    parts.push(`${formatInt(covered.length)} sensors would lose their authorisation.`);
  if (scope === 'global')
    parts.push(`${formatInt(read.farmNodes)} farm nodes would be marked down.`);
  return parts.join(' ');
}

/**
 * The switch just recorded. Recorded is not applied: the verdict on the nodes comes first and is
 * read again until it is confirmed.
 */
function Engaged({
  initial,
  answeredAt,
  onClose,
}: {
  initial: KillSwitch;
  /** When the engagement answered: what it said is the reading until a newer one. */
  answeredAt: number;
  onClose: () => void;
}) {
  const location = useLocation();
  const q = useKillSwitch(initial.id);
  const k = q.data ?? initial;
  const now = useNowTicking();
  const asOf = useOutOfDate(
    { dataUpdatedAt: q.dataUpdatedAt || answeredAt, isError: q.isError },
    refreshInterval(k, now),
  );
  const released = k.state === 'released';
  return (
    <Dialog
      open
      onClose={onClose}
      title={released ? 'Kill switch released' : 'Kill switch engaged'}
      description={
        released
          ? 'It was released since. Whether the nodes apply the release is shown below.'
          : 'Recorded. Whether the nodes apply it is shown below and read again until they do.'
      }
      size="md"
      footer={
        <Button variant="primary" onClick={onClose}>
          Close
        </Button>
      }
    >
      <div className={styles.stack} role="group" aria-label="Kill switch state">
        {typeof asOf === 'number' && <StaleWarning at={asOf} reason={q.error?.message} />}
        <Verdict k={k} asOf={asOf} />
        <SwitchProblems k={k} />
        <KeyValues
          label="Engaged"
          items={[
            ['Scope', SCOPE_LABEL[k.scope]],
            ['Target', k.target ? <span className="mono">{k.target}</span> : '—'],
            ['State', k.state === 'engaged' ? 'Engaged' : 'Released'],
            ['Objects stopped', formatInt(k.affected.length)],
          ]}
        />
        {k.affected.length > 0 && (
          <ul className={`${styles.list} linked-text`} aria-label="Objects stopped">
            {k.affected.slice(0, 50).map((a) => (
              <li key={a}>
                <AffectedLink entry={a} />
              </li>
            ))}
          </ul>
        )}
        <p className={styles.small} style={{ margin: 0 }}>
          {k.scope === 'session'
            ? 'There is nothing to release.'
            : 'Releasing it takes a two-person request.'}{' '}
          <Link to={withGlobalParams(paths.killSwitch(k.id), location.search)}>
            Open the kill switch and every node
          </Link>
        </p>
      </div>
    </Dialog>
  );
}
