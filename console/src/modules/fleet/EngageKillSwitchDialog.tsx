import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import type { KillSwitch, KillSwitchScope } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import { Button, Dialog, Field, Select, TextInput, Textarea } from '@/components';
import { formatInt } from '@/lib/format';
import { useDecoyLookup, useEngageKillSwitch, useFleetHealth, useSensorLookup } from './data';
import { fleetPaths } from './paths';
import { sensorGroups } from './placement';
import { ChangeError, KeyValues, PermissionLine, styles } from './ui';
import {
  KILL_SWITCH_SCOPES,
  SCOPE_EFFECT,
  SCOPE_LABEL,
  isExposedState,
  scopeNeedsTarget,
} from './vocab';

/** An affected object (`decoy:<id>`, `sensor:<id>`, `farm_node:<name>`) as a link. */
export function AffectedLink({ entry }: { entry: string }) {
  const location = useLocation();
  const [kind, id = ''] = entry.split(/:(.*)/s);
  const to =
    kind === 'decoy'
      ? fleetPaths.decoy(id)
      : kind === 'sensor'
        ? fleetPaths.sensor(id)
        : kind === 'farm_node'
          ? fleetPaths.farmNode(id)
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
  const location = useLocation();
  const access = useOperationAccess('engageKillSwitch');
  const engage = useEngageKillSwitch();
  const decoys = useDecoyLookup();
  const sensors = useSensorLookup();
  const health = useFleetHealth();
  const [scope, setScope] = useState<KillSwitchScope>(initial?.scope ?? 'decoy');
  const [target, setTarget] = useState(initial?.target ?? '');
  const [reason, setReason] = useState('');
  const [engaged, setEngaged] = useState<KillSwitch | null>(null);

  const exposed = (decoys.data?.items ?? []).filter(
    (d) => isExposedState(d.spec.lifecycle) || d.spec.lifecycle === 'approved',
  );
  const groups = sensorGroups(sensors.data?.items ?? []);
  const farmNodes = (health.data?.nodes ?? []).filter((n) => n.kind === 'farm_node').length;
  const reach =
    scope === 'decoy'
      ? target
        ? 1
        : 0
      : scope === 'sensor_group'
        ? exposed.filter((d) => d.spec.sensor_group === target).length
        : scope === 'global'
          ? exposed.length
          : null;
  const needsTarget = scopeNeedsTarget(scope);
  const ready = access.allowed && reason.trim().length > 0 && (!needsTarget || !!target.trim());

  const submit = async () => {
    if (!ready) return;
    try {
      const res = await engage.mutateAsync({
        body: {
          scope,
          reason: reason.trim(),
          ...(needsTarget ? { target: target.trim() } : {}),
        },
      });
      setEngaged(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };

  if (engaged)
    return (
      <Dialog
        open
        onClose={onClose}
        title="Kill switch engaged"
        size="md"
        footer={
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        }
      >
        <div className={styles.stack} role="status" aria-label="Kill switch state">
          <KeyValues
            label="Engaged"
            items={[
              ['Scope', SCOPE_LABEL[engaged.scope]],
              ['Target', engaged.target ? <span className="mono">{engaged.target}</span> : '—'],
              ['State', engaged.state === 'engaged' ? 'Engaged' : 'Released'],
              ['Objects stopped', formatInt(engaged.affected.length)],
            ]}
          />
          {engaged.affected.length > 0 && (
            <ul className={styles.list} aria-label="Objects stopped">
              {engaged.affected.slice(0, 50).map((a) => (
                <li key={a}>
                  <AffectedLink entry={a} />
                </li>
              ))}
            </ul>
          )}
          <p className={styles.small} style={{ margin: 0 }}>
            {engaged.scope === 'session'
              ? 'The session was cut off; there is nothing to release.'
              : 'Releasing it takes a two-person request.'}{' '}
            <Link to={withGlobalParams(fleetPaths.killSwitch(engaged.id), location.search)}>
              Open the kill switch
            </Link>
          </p>
        </div>
      </Dialog>
    );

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
            Cancel
          </Button>
          <Button
            variant="danger"
            disabled={!ready}
            title={access.allowed ? undefined : access.reason}
            loading={engage.isPending}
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
          {reach !== null && ` ${formatInt(reach)} exposed decoys would stop answering.`}
          {(scope === 'twin_farm' || scope === 'global') &&
            ` ${formatInt(farmNodes)} farm nodes would be marked down.`}
        </p>
        <Field label="Reason (recorded in the audit log)" hint="1 to 1000 characters">
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={1000}
          />
        </Field>
        <ChangeError error={engage.error} label="Kill switch refused" />
      </form>
    </Dialog>
  );
}
