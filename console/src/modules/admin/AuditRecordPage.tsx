import { Link, useParams } from 'react-router';
import { Card, ErrorState, KeyValues, Page, PageHeader, SkeletonText, When } from '@/components';
import { JsonTree } from '@/investigation';
import { useTimeRange } from '@/app/time';
import { quoteValue } from '@/lib/query';
import { OutcomeBadge } from './AuditLogPage';
import { useAuditRecord } from './data';
import { AdminNav, Mono, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

/**
 * One audit record, every field as the API returns it. The hash-chain fields are shown, not
 * verified: the console does not recompute the chain.
 */
export function AuditRecordPage() {
  const { id = '' } = useParams();
  return (
    <Page>
      <Gate operation="getAuditRecord">
        <RecordBody id={id} />
      </Gate>
    </Page>
  );
}

function RecordBody({ id }: { id: string }) {
  const { now } = useTimeRange();
  const q = useAuditRecord(id);
  const r = q.data;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!r)
    return (
      <div aria-busy="true" aria-label="Loading record">
        <SkeletonText lines={8} lineHeight={16} />
      </div>
    );
  return (
    <>
      <PageHeader
        title={`Audit record ${r.seq}`}
        meta={<OutcomeBadge outcome={r.outcome} />}
        description={r.route}
        breadcrumbs={[
          { label: 'Administration', to: paths.admin },
          { label: 'Audit log', to: paths.auditLog },
          { label: String(r.seq) },
        ]}
      />
      <AdminNav />
      <Card title="Action">
        <KeyValues
          items={[
            ['Time', <When key="t" at={r.at} now={now} />],
            ['Action', r.action],
            ['Route', <Mono key="r">{r.route}</Mono>],
            ['Outcome', r.outcome],
            ['Status', r.status === null || r.status === undefined ? '—' : String(r.status)],
            ['Error', r.error ?? '—'],
            ['Permission', r.permission ?? '—'],
            ['Mode', r.mode ?? '—'],
            ['Named grant', r.grant ? <Mono key="g">{r.grant}</Mono> : '—'],
            [
              'Approval',
              r.approval ? (
                <Link key="a" to={paths.approval(r.approval)}>
                  {r.approval}
                </Link>
              ) : (
                '—'
              ),
            ],
            ['Object', r.object ? <Mono key="o">{`${r.object.kind} ${r.object.id}`}</Mono> : '—'],
            ['Request', <Mono key="q">{r.request_id}</Mono>],
          ]}
        />
      </Card>
      <Card title="Actor">
        <KeyValues
          items={[
            ['Name', r.actor.name ?? '—'],
            ['Identifier', <Mono key="i">{r.actor.id}</Mono>],
            ['Kind', r.actor.kind],
            ['Roles', r.actor.roles.join(', ') || '—'],
            ['API key', r.actor.api_key ? <Mono key="k">{r.actor.api_key}</Mono> : '—'],
            ['Key owner', r.actor.owner ?? '—'],
            ['Client address', r.source ?? '—'],
          ]}
        />
      </Card>
      <Card title="Integrity chain">
        <div className={styles.stack}>
          <p className={styles.note}>
            These fields are shown as the API returns them. The console does not recompute or verify
            the chain; verify it with the API’s own tooling.
          </p>
          <KeyValues
            items={[
              ['Position', String(r.seq)],
              ['Record hash', <Mono key="h">{r.hash}</Mono>],
              ['Previous record hash', <Mono key="p">{r.prev_hash}</Mono>],
              ['State before (digest)', r.before ? <Mono key="b">{r.before}</Mono> : '—'],
              ['State after (digest)', r.after ? <Mono key="a">{r.after}</Mono> : '—'],
            ]}
          />
          {r.seq > 1 && (
            <Link to={paths.auditQuery(`seq:${quoteValue(String(r.seq - 1))}`)}>
              Previous record in the log
            </Link>
          )}
        </div>
      </Card>
      {r.detail && (
        <Card title="Detail">
          <JsonTree value={r.detail} label="Record detail" />
        </Card>
      )}
    </>
  );
}
