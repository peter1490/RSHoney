import { Link, useLocation, useNavigate, useParams } from 'react-router';
import { useMemo, useState } from 'react';
import type { ExposureClass, KillSwitch, DecoyView, Sensor, Decoy } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useTimeRange } from '@/app/time';
import {
  Badge,
  Card,
  ErrorState,
  Field,
  KeyValues,
  Page,
  PageHeader,
  Select,
  Skeleton,
} from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import {
  useApprovalsFor,
  useDecoy,
  useEngagedKillSwitches,
  useFleetHealth,
  usePersona,
  useLastDegradedSession,
  useProfileVersion,
  useSensorLookup,
  useInternalRanges,
} from './data';
import { covers } from './killStanding';
import { publicAddress } from './addresses';
import { DecoyActions } from './DecoyActions';
import { BurnBadge, ChannelBadge, ExposureBadge, FleetNav, LifecycleBadge, styles } from './ui';
import { EXPOSURE_CLASS_LABEL, SCOPE_LABEL, isInternetFacing } from './vocab';
import { ApprovalRequest, ApprovalStatus } from '@/components/approval';

const APPROVAL_SCOPE_LABEL: Record<string, string> = {
  deploy: 'Deployment',
  exposure: 'Exposure',
  egress: 'Egress policy',
  twin_policy: 'Twin policy',
};

/** Engaged kill switches that stop this decoy (the ones `setDecoyLifecycle` checks). */
export function coveringSwitches(
  switches: readonly KillSwitch[],
  decoy: DecoyView,
  sensors: ReadonlyMap<string, Sensor>,
): readonly KillSwitch[] {
  const lookups = { decoys: new Map([[decoy.id, decoy.spec]]), sensors };
  return switches.filter(
    (k) => k.state === 'engaged' && covers(k, 'decoy', decoy.id, lookups) === true,
  );
}

/**
 * One decoy (docs/05 §2.9, workflows W4 and W5): placement, persona, profile versions and
 * vulnerability packs, health and burn status, the kill switches covering it, recorded approvals
 * and pending requests. Changes (deploy, pause, rotate, retire, edit, delete) are in
 * `DecoyActions`; internet exposure is a two-person request.
 */
export function DecoyPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const resource = useDecoy(id);
  const health = useFleetHealth();
  const switches = useEngagedKillSwitches();
  const sensors = useSensorLookup();
  const ranges = useInternalRanges();
  const approvals = useApprovalsFor(id, !!resource.data);
  const { now } = useTimeRange();
  const lastDegraded = useLastDegradedSession(id, now, !!resource.data);
  const suspect = lastDegraded.data?.items[0];
  const decoy = resource.data?.body ?? null;
  const etag = resource.data?.etag ?? decoy?.meta.etag ?? '';
  const burn = useMemo(() => health.data?.decoys.find((d) => d.id === id), [health.data, id]);
  const covering = useMemo(
    () =>
      decoy
        ? coveringSwitches(
            switches.data?.items ?? [],
            decoy,
            new Map((sensors.data?.items ?? []).map((s) => [s.id, s.spec])),
          )
        : [],
    [decoy, switches.data, sensors.data],
  );
  const link = (to: string) => withGlobalParams(to, location.search);

  if (resource.isPending)
    return (
      <Page>
        <PageHeader title="Decoy" />
        <Skeleton height={320} />
      </Page>
    );
  if (!decoy)
    return (
      <Page>
        <PageHeader
          title="Decoy"
          breadcrumbs={[{ label: 'Fleet', to: link(paths.fleet) }, { label: id }]}
        />
        <ErrorState error={resource.error} onRetry={() => void resource.refetch()} />
      </Page>
    );

  const spec = decoy.spec;
  const title = spec.name ?? decoy.id;
  const sessionsQuery = `decoy:${quoteValue(decoy.id)}`;
  const pending = (approvals.data?.items ?? []).filter((a) => a.effective_status === 'pending');

  return (
    <Page>
      <PageHeader
        title={title}
        breadcrumbs={[
          { label: 'Fleet', to: link(paths.fleet) },
          { label: 'Decoys', to: link(paths.fleet) },
          { label: title },
        ]}
        meta={
          <>
            <LifecycleBadge state={spec.lifecycle} />
            <ExposureBadge exposure={spec.exposure} />
            {burn && <BurnBadge burn={burn.burn} />}
          </>
        }
        actions={
          <DecoyActions
            decoy={decoy}
            etag={etag}
            covering={covering}
            onReload={() => void resource.refetch()}
            onDeleted={() => navigate(link(paths.fleet))}
          />
        }
      />
      <FleetNav />
      {covering.length > 0 && (
        <div role="status" aria-label="Kill switches in force" className={styles.danger}>
          <p style={{ margin: 0 }}>
            <strong>Stopped by a kill switch.</strong> Deploying or resuming this decoy is refused
            until every switch below is released (two-person request).
          </p>
          <ul className={styles.list}>
            {covering.map((k) => (
              <li key={k.id}>
                <Link to={link(paths.killSwitch(k.id))}>{SCOPE_LABEL[k.scope]}</Link> engaged by{' '}
                {k.engaged_by} at {formatTimestamp(k.engaged_at)}: <span>{k.reason}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {pending.length > 0 && (
        <div className={styles.stack}>
          {pending.map((a) => (
            <ApprovalStatus key={a.id} approval={a} />
          ))}
        </div>
      )}
      <div className={styles.grid2}>
        <Card title="Placement">
          <KeyValues
            label="Placement"
            items={[
              ['Sensor group', spec.sensor_group],
              [
                'Addresses',
                spec.addresses.length > 0 ? (
                  <span className="mono">{spec.addresses.join(', ')}</span>
                ) : (
                  'None'
                ),
              ],
              ['Exposure', <ExposureBadge key="e" exposure={spec.exposure} />],
              [
                'Reachable from the Internet',
                <Reachability key="r" decoy={spec} internal={ranges.data?.ranges ?? null} />,
              ],
              ['Egress', spec.egress ? spec.egress.mode.replace(/_/g, ' ') : 'Default (deny all)'],
              [
                'Twin promotion',
                spec.twin_policy?.enabled
                  ? `To pool ${spec.twin_policy.pool ?? 'default'}, at most ${formatInt(spec.twin_policy.max_concurrent)} at once`
                  : 'Off',
              ],
              [
                'Labels',
                Object.keys(spec.labels ?? {}).length > 0 ? (
                  <ul className={styles.list}>
                    {Object.entries(spec.labels ?? {}).map(([k, v]) => (
                      <li key={k}>
                        <span className="mono">{k}</span>: <span>{v}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  'None'
                ),
              ],
            ]}
          />
        </Card>
        <Card title="Health">
          {burn ? (
            <>
              <KeyValues
                label="Health"
                items={[
                  ['Burn status', <BurnBadge key="b" burn={burn.burn} />],
                  ['Sessions (24 h)', formatInt(burn.telemetry?.sessions_24h ?? 0)],
                  ['From known scanners', formatInt(burn.telemetry?.scanner_sessions_24h ?? 0)],
                  ['Degraded answers (24 h)', formatInt(burn.telemetry?.degraded_answers_24h ?? 0)],
                  [
                    'Last session',
                    burn.telemetry?.last_session_at
                      ? formatTimestamp(burn.telemetry.last_session_at)
                      : 'None',
                  ],
                  [
                    'Public honeypot tags',
                    (burn.telemetry?.honeypot_tags ?? []).length > 0 ? (
                      <ul className={styles.list}>
                        {(burn.telemetry?.honeypot_tags ?? []).map((t, i) => (
                          <li key={i}>{t}</li>
                        ))}
                      </ul>
                    ) : (
                      'None'
                    ),
                  ],
                ]}
              />
              {burn.reasons.length > 0 && (
                <ul className={styles.list} aria-label="Why">
                  {burn.reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              )}
            </>
          ) : health.isError ? (
            <ErrorState error={health.error} compact />
          ) : health.isPending ? (
            <Skeleton height={120} />
          ) : (
            <p className={styles.muted}>Not in the health report (not deployed).</p>
          )}
          <p className={styles.row}>
            <Link to={link(paths.sessionsQuery(sessionsQuery))}>Sessions on this decoy</Link>
            <Link
              to={link(
                paths.sessionsQuery(`${sessionsQuery} event.rshoney.response.fidelity:degraded`),
              )}
            >
              Sessions with degraded answers
            </Link>
            {suspect && (
              <Link
                to={link(paths.session(suspect.id))}
                title="The session that most likely identified the decoy: replay it in the lab from its page"
              >
                Last degraded answer ({formatTimestamp(suspect.started_at)})
              </Link>
            )}
          </p>
        </Card>
        <PersonaCard id={spec.persona} />
        <Card title="Profiles" subtitle="Protocol profiles, surfaces and vulnerability packs">
          {spec.profiles.length === 0 ? (
            <p className={styles.muted}>No profile.</p>
          ) : (
            <div className={styles.stack}>
              {spec.profiles.map((p) => (
                <ProfileBindingView
                  key={p.profile}
                  profile={p.profile}
                  surfaces={p.surfaces.map(
                    (s) =>
                      `${s.transport ?? 'tcp'}/${s.port} ${s.protocol}${s.tls ? ` (TLS: ${s.tls.certificate})` : ''}`,
                  )}
                  vulnPacks={p.vuln_packs ?? []}
                />
              ))}
            </div>
          )}
        </Card>
        <Card title="Approvals" subtitle="Two-person decisions recorded on the decoy">
          {(spec.approvals ?? []).length === 0 ? (
            <p className={styles.muted}>None recorded.</p>
          ) : (
            <ul className={styles.list} aria-label="Recorded approvals">
              {(spec.approvals ?? []).map((a, i) => (
                <li key={i}>
                  {APPROVAL_SCOPE_LABEL[a.scope] ?? a.scope}: {a.approver}, {formatTimestamp(a.at)}
                  {a.comment ? (
                    <>
                      {' '}
                      — <span>{a.comment}</span>
                    </>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
          {approvals.isError && (
            <p className={styles.small}>Approval requests could not be read.</p>
          )}
        </Card>
        <Card title="Record">
          <KeyValues
            label="Record"
            items={[
              [
                'Identifier',
                <span key="i" className="mono">
                  {decoy.id}
                </span>,
              ],
              ['Revision', formatInt(decoy.meta.revision)],
              ['Created', `${formatTimestamp(decoy.meta.created_at)} by ${decoy.meta.created_by}`],
              ['Changed', `${formatTimestamp(decoy.meta.updated_at)} by ${decoy.meta.updated_by}`],
            ]}
          />
        </Card>
      </div>
      {!isInternetFacing(spec.exposure) && spec.lifecycle !== 'retired' && (
        <ExposureRequest decoyId={decoy.id} current={spec.exposure} />
      )}
    </Page>
  );
}

/**
 * Exposure follows the address: a decoy on an address that is not internal is Internet-facing
 * whatever its class says.
 */
function Reachability({ decoy, internal }: { decoy: Decoy; internal: readonly string[] | null }) {
  const location = useLocation();
  if (isInternetFacing(decoy.exposure)) return <>Yes: its exposure class says so.</>;
  if (internal === null) return <>Not known: the internal ranges were not read.</>;
  const address = publicAddress(decoy.addresses, internal);
  if (address === null) return <>No: every address is internal.</>;
  return (
    <strong className={styles.errors}>
      Yes: <span className="mono">{address}</span> is not an internal address (see{' '}
      <Link to={withGlobalParams(paths.internalRanges, location.search)}>internal ranges</Link>).
    </strong>
  );
}

function PersonaCard({ id }: { id: string }) {
  const location = useLocation();
  const persona = usePersona(id);
  const p = persona.data?.body;
  return (
    <Card title="Persona">
      {p ? (
        <KeyValues
          label="Persona"
          items={[
            [
              'Name',
              <Link key="n" to={withGlobalParams(paths.persona(id), location.search)}>
                {p.spec.persona}
              </Link>,
            ],
            ['Host name', p.spec.host.fqdn ?? p.spec.host.hostname],
            ['Operating system', `${p.spec.os.name} ${p.spec.os.version}`],
            ['Time zone', p.spec.timezone],
            ['Organisation', p.spec.world?.organisation ?? p.spec.world?.id ?? '—'],
          ]}
        />
      ) : persona.isError ? (
        <ErrorState error={persona.error} compact />
      ) : (
        <Skeleton height={100} />
      )}
    </Card>
  );
}

function ProfileBindingView({
  profile,
  surfaces,
  vulnPacks,
}: {
  profile: string;
  surfaces: string[];
  vulnPacks: string[];
}) {
  const location = useLocation();
  const version = useProfileVersion(profile);
  const channel = version.data?.body.spec.channel;
  return (
    <div>
      <p className={styles.row} style={{ margin: 0 }}>
        <Link
          className="mono"
          to={withGlobalParams(paths.profileVersion(profile), location.search)}
        >
          {profile}
        </Link>
        {channel && <ChannelBadge channel={channel} />}
        {version.isError && <Badge tone="danger">Not registered</Badge>}
      </p>
      <p className={styles.small} style={{ margin: 0 }}>
        Surfaces: <span className="mono">{surfaces.join(', ') || 'none'}</span>
      </p>
      <p className={styles.small} style={{ margin: 0 }}>
        Vulnerability packs:{' '}
        {vulnPacks.length > 0 ? <span className="mono">{vulnPacks.join(', ')}</span> : 'none'}
      </p>
    </div>
  );
}

/** Widening to an internet-facing class: a two-person `decoy.exposure` request. */
function ExposureRequest({ decoyId, current }: { decoyId: string; current: ExposureClass }) {
  const [target, setTarget] = useState<ExposureClass>('external_unattributed');
  return (
    <Card
      title="Internet exposure"
      subtitle={`Now ${EXPOSURE_CLASS_LABEL[current].toLowerCase()}. Exposing a decoy to the internet takes two people.`}
    >
      <div className={styles.stack}>
        <Field label="Exposure to request">
          <Select<ExposureClass>
            value={target}
            onChange={setTarget}
            options={[
              {
                value: 'external_unattributed',
                label: EXPOSURE_CLASS_LABEL.external_unattributed,
              },
              { value: 'external_branded', label: EXPOSURE_CLASS_LABEL.external_branded },
            ]}
          />
        </Field>
        <ApprovalRequest
          invalidates={['approvals', 'fleet']}
          key={target}
          kind="decoy.exposure"
          objectId={decoyId}
          change={{ exposure: target }}
          what={`Exposure as ${EXPOSURE_CLASS_LABEL[target].toLowerCase()}`}
        />
      </div>
    </Card>
  );
}
