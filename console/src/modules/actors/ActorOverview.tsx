import { Link, useLocation } from 'react-router';
import type { ActorDetail, FingerprintKind } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { Badge, Card, EmptyState } from '@/components';
import { BarList, DataTable, EntityLink, type ColumnDef } from '@/investigation';
import { formatInt } from '@/lib/format';
import { actorPaths } from './paths';
import styles from './actors.module.css';

export const FINGERPRINT_LABEL: Record<FingerprintKind, string> = {
  tls_client: 'TLS client hello',
  ssh_client: 'SSH client',
  http2_client: 'HTTP/2 settings',
  http_header_order: 'HTTP header order',
  tcp_client: 'TCP options',
  tool_identity: 'Tool identity',
};

const ROLE_LABEL = {
  participant: 'Participant',
  scanner: 'Scanner',
  exploiter: 'Exploiter',
  operator: 'Operator',
} as const;

type Fingerprint = ActorDetail['fingerprints'][number];

const FP_COLUMNS: readonly ColumnDef<Fingerprint>[] = [
  { id: 'kind', header: 'Kind', value: (f) => FINGERPRINT_LABEL[f.kind], width: 150 },
  {
    id: 'value',
    header: 'Value',
    value: (f) => f.value,
    cell: (f) => <span className={styles.mono}>{f.value}</span>,
    width: 360,
  },
  {
    id: 'sources',
    header: 'Sources',
    value: (f) => f.sources,
    width: 90,
    align: 'end',
    sortDescFirst: true,
  },
];

function Chips({ items, empty }: { items: readonly React.ReactNode[]; empty: string }) {
  if (items.length === 0) return <p className={styles.muted}>{empty}</p>;
  return (
    <ul className={styles.chips}>
      {items.map((item, i) => (
        <li key={i}>{item}</li>
      ))}
    </ul>
  );
}

/**
 * The actor's profile (docs/05 §2.4): infrastructure, client fingerprints, tools, decoys,
 * products, vulnerabilities, honeytokens, linked intelligence, campaigns and lineage. Every value
 * that came from an attacker or an analyst is text; intelligence references are never links.
 */
export function ActorOverview({ actor }: { actor: ActorDetail }) {
  const { search } = useLocation();
  const infra = actor.infrastructure;
  return (
    <div className={styles.grid2}>
      <Card title="Infrastructure" subtitle={`${formatInt(infra.addresses.length)} addresses`}>
        <div className={styles.form}>
          <Chips
            items={infra.addresses.slice(0, 24).map((ip) => (
              <EntityLink key={ip} kind="ip" id={ip} />
            ))}
            empty="No address."
          />
          {infra.addresses.length > 24 && (
            <p className={styles.muted}>
              {formatInt(infra.addresses.length - 24)} more on the Sources tab.
            </p>
          )}
          <BarList
            label="Networks"
            items={infra.networks.slice(0, 8).map((n) => ({
              key: n.value,
              label: <span className={styles.mono}>{n.value}</span>,
              text: n.value,
              value: n.sources,
            }))}
          />
          <BarList
            label="Hosting"
            items={infra.hosting.map((h) => ({ key: h.value, label: h.value, value: h.sources }))}
          />
          <p className={styles.muted}>
            Autonomous systems:{' '}
            {infra.autonomous_systems.length
              ? infra.autonomous_systems.map((n) => `AS${n}`).join(', ')
              : 'none known'}
          </p>
        </div>
      </Card>
      <Card title="Client fingerprints" subtitle="Most shared first" flush>
        <DataTable
          label="Client fingerprints"
          stateKey={null}
          rows={actor.fingerprints}
          columns={FP_COLUMNS}
          rowKey={(f) => `${f.kind}:${f.value}`}
          defaultSort={{ id: 'sources', desc: true }}
          height={240}
          exportName={`actor-${actor.id}-fingerprints`}
          emptyState={<EmptyState compact title="No fingerprint" />}
        />
      </Card>
      <Card title="Tools">
        {actor.tool_counts.length ? (
          <BarList
            label="Tools"
            items={actor.tool_counts.map((t) => ({
              key: t.value,
              label: t.value,
              value: t.sources,
            }))}
          />
        ) : (
          <p className={styles.muted}>No tool identified.</p>
        )}
      </Card>
      <Card title="Decoys touched">
        {actor.decoy_counts.length ? (
          <BarList
            label="Decoys touched"
            items={actor.decoy_counts.slice(0, 10).map((d) => ({
              key: d.value,
              label: <EntityLink kind="decoy" id={d.value} plain />,
              text: d.value,
              value: d.sources,
            }))}
          />
        ) : (
          <p className={styles.muted}>No decoy.</p>
        )}
      </Card>
      <Card title="Products and vulnerabilities">
        <div className={styles.form}>
          <BarList
            label="Products targeted"
            items={actor.products.map((p) => ({ key: p.value, label: p.value, value: p.sources }))}
          />
          <Chips
            items={actor.vulns.map((v) => (
              <EntityLink key={v} kind="vulnerability" id={v} />
            ))}
            empty="No vulnerability attempted."
          />
        </div>
      </Card>
      <Card
        title="Honeytokens"
        subtitle="Taken by its sources, and reused (a reuse links sources near-certainly)"
      >
        <dl className={styles.dl}>
          <dt>Taken</dt>
          <dd>
            <Chips
              items={actor.honeytokens.taken.map((t) => (
                <span key={t} className={styles.mono}>
                  {t}
                </span>
              ))}
              empty="None."
            />
          </dd>
          <dt>Reused</dt>
          <dd>
            <Chips
              items={actor.honeytokens.reused.map((t) => (
                <Badge key={t} tone="danger">
                  <span className={styles.mono}>{t}</span>
                </Badge>
              ))}
              empty="None."
            />
          </dd>
        </dl>
        <p className={styles.muted}>
          <Link to={withGlobalParams(paths.honeytokens, search)}>Open honeytokens</Link>
        </p>
      </Card>
      <Card title="Campaigns and lineage">
        <dl className={styles.dl}>
          <dt>Campaigns</dt>
          <dd>
            <Chips
              items={actor.campaigns.map((c) => (
                <Link key={c.id} to={withGlobalParams(actorPaths.campaign(c.id), search)}>
                  <span className={styles.mono}>{c.id}</span> · {ROLE_LABEL[c.role]}
                  {c.ongoing ? ' · ongoing' : ''}
                </Link>
              ))}
              empty="None."
            />
          </dd>
          <dt>Split from</dt>
          <dd>
            {actor.lineage.split_from ? (
              <EntityLink kind="actor" id={actor.lineage.split_from} />
            ) : (
              '—'
            )}
          </dd>
          <dt>Merged into</dt>
          <dd>
            {actor.lineage.merged_into ? (
              <EntityLink kind="actor" id={actor.lineage.merged_into} />
            ) : (
              '—'
            )}
          </dd>
          <dt>Absorbed</dt>
          <dd>
            <Chips
              items={actor.lineage.absorbed.map((a) => (
                <EntityLink key={a} kind="actor" id={a} />
              ))}
              empty="None."
            />
          </dd>
        </dl>
      </Card>
      <Card
        title="Linked intelligence"
        subtitle="References to threat-intelligence objects, as text"
      >
        {actor.intel_refs.length ? (
          <ul className={styles.plainList} aria-label="Linked intelligence">
            {actor.intel_refs.map((r, i) => (
              <li key={i} className={styles.mono}>
                {r}
              </li>
            ))}
          </ul>
        ) : (
          <p className={styles.muted}>No linked intelligence object.</p>
        )}
      </Card>
    </div>
  );
}
