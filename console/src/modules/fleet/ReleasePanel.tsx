/**
 * Releasing an engaged switch: what comes back and what stays stopped, decoys that can be left
 * paused (one person: it only keeps more stopped), and the two-person request. Nothing here
 * releases anything; the request is executed from its approval page.
 */

import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import type { KillSwitch, KillSwitchScope } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useNowTicking } from '@/app/time';
import { useOperationAccess } from '@/auth';
import { Banner, Button, Card, ChangeError, Checkbox, describeError } from '@/components';
import { ApprovalRequest, ApprovalStatus } from '@/components/approval';
import { pausedDecoys, releaseEffect, type ReleaseItem } from '@/domain/killStanding';
import { useOutOfDate } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import {
  engagedInterval,
  isCut,
  useApprovalsFor,
  useDecoyLookup,
  useEngagedKillSwitches,
  useKeepPaused,
  useSensorLookup,
} from './data';
import { AffectedLink } from './EngageKillSwitchDialog';
import { styles } from './ui';

/** Decoys listed one by one for the keep-paused choice; above this, only "every decoy". */
const LISTED = 50;

/** What a release gives back besides the records the switch changed. */
const ALSO: Partial<Record<KillSwitchScope, string>> = {
  sensor: 'The sensor’s authorisation returns, unless another engaged switch covers it.',
  sensor_group:
    'The authorisation of the group’s sensors returns, unless another engaged switch covers them.',
  twin_farm: 'Sessions can be handed to twins again.',
  global: 'The authorisation of the sensors returns, unless another engaged switch covers them.',
};

function Items({
  label,
  items,
  empty,
}: {
  label: string;
  items: readonly ReleaseItem[];
  empty?: string;
}) {
  if (items.length === 0 && !empty) return null;
  return (
    <div>
      <h3 className={styles.small}>{label}</h3>
      {items.length === 0 ? (
        <p className={styles.muted}>{empty}</p>
      ) : (
        <ul className={styles.list} aria-label={label}>
          {items.map((i) => (
            <li key={i.object}>
              <AffectedLink entry={i.object} /> {i.why ? `(${i.why})` : `returns to ${i.state}`}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function ReleasePanel({ k }: { k: KillSwitch }) {
  const location = useLocation();
  const approvals = useApprovalsFor(k.id, true);
  const engaged = useEngagedKillSwitches();
  const decoys = useDecoyLookup();
  const sensors = useSensorLookup();
  const keepAccess = useOperationAccess('keepPausedOnRelease');
  const keepPaused = useKeepPaused();
  const [all, setAll] = useState(false);
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());

  const paused = pausedDecoys(k);
  const already = new Set(k.keep_paused?.decoys ?? []);
  const alreadyAll = k.keep_paused?.all === true;
  const add = [...chosen].filter((d) => !already.has(d));
  const choice = all && !alreadyAll ? { all: true } : add.length ? { decoys: add } : null;

  const now = useNowTicking();
  const engagedAsOf = useOutOfDate(engaged, engagedInterval(engaged.data?.items ?? [], now));
  const incomplete =
    engagedAsOf === 'rereading'
      ? 'the engaged switches are being read again'
      : engagedAsOf
        ? `the engaged switches were last read at ${formatTimestamp(engagedAsOf)}`
        : engaged.data && isCut(engaged.data)
          ? 'not every engaged switch was read: one may cover it'
          : null;
  const read = engaged.data && decoys.data && sensors.data;
  const effect = read
    ? releaseEffect(
        k,
        engaged.data.items,
        {
          decoys: new Map(decoys.data.items.map((d) => [d.id, d.spec])),
          sensors: new Map(sensors.data.items.map((s) => [s.id, s.spec])),
          allSensors: !isCut(sensors.data),
        },
        { all, decoys: chosen },
        incomplete,
      )
    : null;
  const unreadable = engaged.error ?? decoys.error ?? sensors.error;

  const open = approvals.data?.items ?? [];
  const pending = open.filter((a) => a.effective_status === 'pending');
  const approved = open.filter((a) => a.effective_status === 'approved');

  const keep = async () => {
    if (!choice) return;
    try {
      await keepPaused.mutateAsync({ path: { id: k.id }, body: choice });
      setChosen(new Set());
      setAll(false);
    } catch {
      // Shown below from the mutation's error.
    }
  };

  return (
    <Card title="Release" subtitle="Takes two people. Nothing is released from this page.">
      <div className={styles.stack}>
        {effect ? (
          <div className={styles.grid2}>
            <Items label="Comes back" items={effect.back} empty="No record the switch changed." />
            <Items label="Stays stopped" items={effect.stays} empty="Nothing is kept stopped." />
          </div>
        ) : unreadable ? (
          <Banner tone="warning" label="Release effect unknown">
            <span>
              What a release would put back is not known: {describeError(unreadable)} The request’s
              summary will say it.
            </span>
          </Banner>
        ) : (
          <p className={styles.muted}>Reading what another switch covers…</p>
        )}
        {effect && <Items label="Not certain" items={effect.unsure} />}
        {ALSO[k.scope] && <p className={styles.small}>{ALSO[k.scope]}</p>}
        {effect && (
          <p className={styles.small}>
            This is what the console can tell from what it read. The summary of the request is what
            the server will do.
          </p>
        )}

        {paused.length > 0 && (
          <fieldset className={styles.form}>
            <legend>Leave decoys paused after the release</legend>
            <Checkbox
              label={`Keep every decoy it paused (${paused.length})`}
              checked={alreadyAll || all}
              disabled={alreadyAll}
              onChange={(e) => setAll(e.target.checked)}
            />
            {paused.length <= LISTED ? (
              paused.map((id) => (
                <Checkbox
                  key={id}
                  label={`Keep ${id} paused`}
                  checked={alreadyAll || all || already.has(id) || chosen.has(id)}
                  disabled={alreadyAll || all || already.has(id)}
                  onChange={(e) => {
                    const next = new Set(chosen);
                    if (e.target.checked) next.add(id);
                    else next.delete(id);
                    setChosen(next);
                  }}
                />
              ))
            ) : (
              <p className={styles.muted}>Too many decoys to choose one by one here.</p>
            )}
            <div>
              <Button
                onClick={() => void keep()}
                disabled={!choice || !keepAccess.allowed}
                title={keepAccess.allowed ? undefined : keepAccess.reason}
                loading={keepPaused.isPending}
              >
                Keep the chosen decoys paused
              </Button>
            </div>
            <p className={styles.small}>
              One person may record this: it only keeps more stopped, and cannot be undone for this
              switch.
            </p>
            <ChangeError error={keepPaused.error} label="Keep paused refused" />
          </fieldset>
        )}

        {approved.map((a) => (
          <Banner key={a.id} tone="warning" label="Approved release request">
            <span>
              <strong>Approved, not executed: nothing is released.</strong> Execute it from{' '}
              <Link to={withGlobalParams(paths.approval(a.id), location.search)}>
                the request {a.id}
              </Link>
              . {a.summary}
            </span>
          </Banner>
        ))}
        {pending.map((a) => (
          <ApprovalStatus key={a.id} approval={a} />
        ))}
        {pending.length === 0 && approvals.data && (
          <ApprovalRequest
            invalidates={['approvals', 'fleet']}
            kind="killswitch.release"
            objectId={k.id}
            change={choice ? { keep_paused: choice } : null}
            what="Releasing this kill switch"
          />
        )}
        {approvals.error && (
          <Banner tone="warning" label="Requests not read">
            <span>
              Whether a release was already requested is not known: {describeError(approvals.error)}
            </span>
          </Banner>
        )}
      </div>
    </Card>
  );
}
