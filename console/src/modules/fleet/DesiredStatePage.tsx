import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import { isApiError } from '@/api';
import type { PublicationSummary } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Card,
  ConfirmDialog,
  ErrorState,
  KeyValues,
  Page,
  PageHeader,
  Skeleton,
  useToast,
  cx,
} from '@/components';
import { ApprovalNeeded } from '@/components/approval';
import { formatInt, formatTimestamp } from '@/lib/format';
import {
  useChangedSince,
  useDesiredStatePreview,
  usePublishDesiredState,
  usePublishedDesiredState,
} from './data';
import { LeftOutList, StaleCatalogues } from './PublicationResult';
import { FleetNav, LifecycleBadge, PermissionLine, styles } from './ui';

/**
 * The signed desired state (docs/02 §3): what is published to the sensors and farm nodes, what
 * the stores describe now, the objects changed since the publication, and publication. A state
 * with validation findings is refused by the API; the button says why before it is pressed.
 */
export function DesiredStatePage() {
  const location = useLocation();
  const toast = useToast();
  const published = usePublishedDesiredState();
  const preview = useDesiredStatePreview();
  const publish = usePublishDesiredState();
  const access = useOperationAccess('publishDesiredState');
  const [confirm, setConfirm] = useState(false);
  const [last, setLast] = useState<PublicationSummary | null>(null);
  const since = published.data?.issued_at ?? null;
  const decoys = useChangedSince('listDecoys', since);
  const sensors = useChangedSince('listSensors', since);
  const farm = useChangedSince('listFarmNodes', since);
  const pools = useChangedSince('listTwinPools', since);
  const link = (to: string) => withGlobalParams(to, location.search);

  const p = published.data;
  const v = preview.data;
  const findings = v?.findings ?? [];
  const changed =
    (decoys.data?.items.length ?? 0) +
    (sensors.data?.items.length ?? 0) +
    (farm.data?.items.length ?? 0) +
    (pools.data?.items.length ?? 0);
  const blocked = !access.allowed
    ? access.reason
    : findings.length > 0
      ? 'The state has validation findings: fix them first'
      : !v
        ? 'Loading the preview'
        : '';
  const noPublication = isApiError(published.error) && published.error.isNotFound;

  return (
    <Page>
      <PageHeader
        title="Desired state"
        description="The signed document the sensors and farm nodes pull. Changes to decoys, sensors, farm nodes and twin pools reach them when it is published."
        actions={
          <Button
            variant="primary"
            disabled={!!blocked}
            title={blocked || undefined}
            onClick={() => {
              publish.reset();
              setConfirm(true);
            }}
          >
            Publish
          </Button>
        }
      />
      <FleetNav />
      {last && (
        <p className={styles.success} role="status" aria-label="Publication">
          Published generation {formatInt(last.generation)} at {formatTimestamp(last.issued_at)},
          signed with {last.key_id}.
        </p>
      )}
      <LeftOutList leftOut={p?.left_out ?? []} />
      <StaleCatalogues nodes={p?.stale_catalogues ?? []} />
      <div className={styles.grid2}>
        <Card title="Published">
          {p ? (
            <KeyValues
              label="Published"
              items={[
                ['Generation', formatInt(p.generation)],
                ['Issued', `${formatTimestamp(p.issued_at)} by ${p.issued_by}`],
                [
                  'Signing key',
                  <span key="k" className="mono">
                    {p.key_id}
                  </span>,
                ],
                [
                  'Audiences',
                  <span key="a" className="mono">
                    {p.audiences.join(', ')}
                  </span>,
                ],
                ...(p.audiences.some((a) => a.startsWith('leaving:'))
                  ? ([
                      [
                        'Leaving nodes',
                        'A leaving:<node> document tells a deleted or retired farm node to stop. Fleet health lists it while it may still run; a row that went is not a machine that stopped.',
                      ],
                    ] as [string, string][])
                  : []),
              ]}
            />
          ) : noPublication ? (
            <p className={styles.muted}>Nothing published yet.</p>
          ) : published.isError ? (
            <ErrorState error={published.error} compact />
          ) : (
            <Skeleton height={100} />
          )}
        </Card>
        <Card title="Now (not published)">
          {v ? (
            <KeyValues
              label="Preview"
              items={[
                ['Decoys deployed', formatInt(v.state.decoys?.length ?? 0)],
                ['Sensors', formatInt(v.state.sensors?.length ?? 0)],
                ['Farm nodes', formatInt(v.state.farm_nodes?.length ?? 0)],
                ['Twin pools', formatInt(v.state.twin_pools?.length ?? 0)],
                [
                  'Validation',
                  findings.length === 0 ? 'No finding' : `${formatInt(findings.length)} findings`,
                ],
              ]}
            />
          ) : preview.isError ? (
            <ErrorState error={preview.error} compact />
          ) : (
            <Skeleton height={100} />
          )}
        </Card>
      </div>
      {findings.length > 0 && (
        <Card title="Validation findings" subtitle="The API refuses to publish until none remain.">
          <ul className={styles.list} aria-label="Validation findings">
            {findings.map((f, i) => (
              <li key={`${f.path}-${i}`}>
                <span className="mono">{f.code}</span> at <span className="mono">{f.path}</span>:{' '}
                <span>{f.message}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Card
        title="Changed since the publication"
        subtitle={
          since
            ? `Objects changed at or after ${formatTimestamp(since)}. Deleted objects are not listed.`
            : 'Nothing published yet: every object is new.'
        }
      >
        {since && changed === 0 && !decoys.isPending ? (
          <p className={styles.muted}>No change since the publication.</p>
        ) : (
          <ul className={cx(styles.list, 'linked-text')} aria-label="Changed objects">
            {(decoys.data?.items ?? []).map((d) => (
              <li key={d.id}>
                Decoy <Link to={link(paths.decoy(d.id))}>{d.spec.name ?? d.id}</Link>{' '}
                <LifecycleBadge state={d.spec.lifecycle} /> changed{' '}
                {formatTimestamp(d.meta.updated_at)} by {d.meta.updated_by}
              </li>
            ))}
            {(sensors.data?.items ?? []).map((s) => (
              <li key={s.id}>
                Sensor <Link to={link(paths.sensor(s.id))}>{s.spec.name}</Link> changed{' '}
                {formatTimestamp(s.meta.updated_at)} by {s.meta.updated_by}
              </li>
            ))}
            {(farm.data?.items ?? []).map((n) => (
              <li key={n.id}>
                Farm node <Link to={link(paths.farmNode(n.id))}>{n.spec.name}</Link> changed{' '}
                {formatTimestamp(n.meta.updated_at)} by {n.meta.updated_by}
              </li>
            ))}
            {(pools.data?.items ?? []).map((t) => (
              <li key={t.id}>
                Twin pool <Link to={link(paths.twinPool(t.id))}>{t.spec.name}</Link> changed{' '}
                {formatTimestamp(t.meta.updated_at)} by {t.meta.updated_by}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {confirm && (
        <ConfirmDialog
          title="Publish the desired state"
          description={`Generation ${formatInt((p?.generation ?? v?.published_generation ?? 0) + 1)} is signed and handed to every sensor and farm node at their next pull.`}
          confirmLabel="Publish"
          tone="primary"
          onConfirm={async () => {
            const res = await publish.mutateAsync();
            setLast(res.body);
            setConfirm(false);
            const left = res.body.left_out?.length ?? 0;
            toast.show({
              title: `Generation ${formatInt(res.body.generation)} published`,
              ...(left > 0
                ? { description: `${formatInt(left)} objects left out: see the list on this page.` }
                : {}),
              tone: left > 0 ? 'warning' : 'success',
            });
          }}
          onClose={() => setConfirm(false)}
          error={publish.error}
        >
          <KeyValues
            label="To publish"
            items={[
              ['Decoys deployed', formatInt(v?.state.decoys?.length ?? 0)],
              ['Changed objects', formatInt(changed)],
            ]}
          />
          <PermissionLine decision={access} />
          {isApiError(publish.error) && publish.error.isApprovalRequired && (
            <ApprovalNeeded approvalId={publish.error.approvalId} what="this publication" />
          )}
        </ConfirmDialog>
      )}
    </Page>
  );
}
