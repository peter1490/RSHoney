/**
 * The outbound queue: webhooks and notifications waiting to be sent, and the dead letters the
 * server gave up on, with the two ways out of one — send it again, or drop it. Bodies are not
 * served. Read and changed with `admin.manage`.
 */

import { outcomeUnknown } from '@/api';
import { useMemo, useState } from 'react';
import { Link, useLocation } from 'react-router';
import type { DeliveryView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Banner,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadMore,
  NotConfiguredNotice,
  Page,
  PageHeader,
  Select,
  describeError,
  useToast,
  failureTitle,
} from '@/components';
import { GatedButton } from '@/components/access';
import { DataTable, useTableUrlState, type ColumnDef, type SortState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import styles from './alerting.module.css';
import { useDeliveries, useDeliveryMutations, useListFields } from './data';
import { AlertingNav, ListQuery, listFailed } from './ui';
import { DEAD_REASON_LABEL, WEBHOOK_EVENT_LABEL } from './vocab';

const DEFAULT_SORT: SortState = { id: 'created_at', desc: true };

type Show = 'dead' | 'waiting' | 'all';
const SHOW: Record<Show, { label: string; filter: string }> = {
  dead: { label: 'Dead letters', filter: 'dead:*' },
  waiting: { label: 'Still queued', filter: '-dead:*' },
  all: { label: 'Everything', filter: '' },
};
const isShow = (v: string): v is Show => v in SHOW;

/** A reason or an event word the console does not know is shown as it is. */
const word = (labels: Record<string, string>, v: string) => labels[v] ?? v;

function Destination({ value }: { value: string }) {
  const location = useLocation();
  if (!value.startsWith('whk_')) return <span className="mono">{value}</span>;
  return (
    <Link
      className="mono"
      to={withGlobalParams(
        `${paths.alertRouting('webhooks')}&edit=${encodeURIComponent(value)}`,
        location.search,
      )}
    >
      {value}
    </Link>
  );
}

function DeliveryState({ d }: { d: DeliveryView }) {
  return d.dead ? (
    <span className={styles.row}>
      <Badge tone="danger">Given up</Badge>
      <span>{word(DEAD_REASON_LABEL, d.dead)}</span>
    </span>
  ) : (
    <span className={styles.row}>
      <Badge tone="neutral">Queued</Badge>
      <span className="num">not before {formatTimestamp(d.next_at)}</span>
    </span>
  );
}

const lastOutcome = (d: DeliveryView): string =>
  [d.last_status ? `HTTP ${d.last_status}` : '', d.last_error ?? ''].filter(Boolean).join(': ');

export function DeliveriesPage() {
  const access = useOperationAccess('listDeliveries');
  return (
    <Page>
      <PageHeader
        title="Deliveries"
        description="Webhooks and notifications waiting to be sent, and those the server gave up on. Nothing here says a receiver got what is still queued or given up."
      />
      <AlertingNav />
      {access.allowed ? (
        <Queue />
      ) : (
        <EmptyState
          title="The outbound queue is for administrators"
          description={`${access.reason}. Ask an administrator what was not delivered.`}
        />
      )}
    </Page>
  );
}

function Queue() {
  const toast = useToast();
  const [showParam, setShow] = useSearchParamState('show', 'dead');
  const show: Show = isShow(showParam) ? showParam : 'dead';
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [dropping, setDropping] = useState<DeliveryView | null>(null);
  const { retry, discard } = useDeliveryMutations();
  const [failed, setFailed] = useState<{ id: string; error: unknown } | null>(null);
  const [sending, setSending] = useState<string | null>(null);
  const facts = useMemo<ColumnDef<DeliveryView>[]>(
    () => [
      {
        id: 'created_at',
        header: 'Queued (UTC)',
        value: (d) => d.created_at,
        cell: (d) => <span className="num">{formatTimestamp(d.created_at)}</span>,
        width: 168,
        sortDescFirst: true,
      },
      {
        id: 'destination',
        header: 'Destination',
        value: (d) => d.destination,
        cell: (d) => <Destination value={d.destination} />,
        width: 250,
        sortable: false,
      },
      {
        id: 'event',
        header: 'Event',
        value: (d) => word(WEBHOOK_EVENT_LABEL, d.event),
        width: 170,
        sortable: false,
      },
      {
        id: 'dead',
        header: 'State',
        value: (d) => d.dead ?? 'queued',
        cell: (d) => <DeliveryState d={d} />,
        width: 320,
        sortable: false,
        required: true,
      },
      {
        id: 'attempts',
        header: 'Attempts',
        value: (d) => d.attempts,
        align: 'end',
        width: 100,
        sortDescFirst: true,
      },
      {
        id: 'last',
        header: 'Last attempt',
        value: (d) => lastOutcome(d),
        cell: (d) => lastOutcome(d) || '—',
        width: 260,
        sortable: false,
      },
    ],
    [],
  );
  const { sort } = useTableUrlState('deliveries', facts, DEFAULT_SORT);
  const fields = useListFields('listDeliveries');
  const q = [SHOW[show].filter, query ? `(${query})` : ''].filter(Boolean).join(' ');
  const list = useDeliveries(q, formatSortParam(sort) ?? undefined);

  const again = async (d: DeliveryView) => {
    setFailed(null);
    setSending(d.id);
    try {
      await retry.mutateAsync({ path: { id: d.id } });
      toast.show({
        title: 'Queued again',
        description: 'It is sent by the queue; this says nothing about the receiver yet.',
        tone: 'success',
      });
    } catch (error) {
      setFailed({ id: d.id, error });
    } finally {
      setSending(null);
    }
  };

  // Not memoised: the buttons follow the page's state.
  const columns: ColumnDef<DeliveryView>[] = [
    ...facts,
    {
      id: 'actions',
      header: 'Dead letter',
      value: () => null,
      cell: (d) =>
        d.dead ? (
          <span className={styles.row}>
            <GatedButton
              operation="retryDelivery"
              size="sm"
              loading={sending === d.id}
              aria-label={`Send ${d.id} again`}
              onClick={() => void again(d)}
            >
              Send again
            </GatedButton>
            <GatedButton
              operation="discardDelivery"
              size="sm"
              variant="ghost"
              aria-label={`Drop ${d.id}`}
              onClick={() => {
                discard.reset();
                setDropping(d);
              }}
            >
              Drop
            </GatedButton>
          </span>
        ) : null,
      width: 200,
      sortable: false,
      required: true,
    },
  ];

  return (
    <div className={styles.stack}>
      <NotConfiguredNotice operation="retryDelivery" consequence="Nothing can be sent again." />
      {failed && (
        <Banner tone="danger" label={failureTitle(failed.error, 'Not queued again')}>
          <span>
            <strong>
              {outcomeUnknown(failed.error) && 'Whether '}
              <span className="mono">{failed.id}</span>
              {failureTitle(
                failed.error,
                ' was not queued again.',
                ' was queued again is not known.',
              )}
            </strong>{' '}
            {describeError(failed.error)}
          </span>
        </Banner>
      )}
      <div className={styles.row} style={{ justifyContent: 'space-between' }}>
        <div style={{ flex: 1, minWidth: 280 }}>
          <ListQuery
            label="Delivery query"
            value={query}
            onSubmit={setQuery}
            fields={fields.fields}
            placeholder="e.g. event:alert.raised attempts:>=3"
            busy={list.isFetching}
            error={list.error}
          />
        </div>
        <Field label="Show">
          <Select<Show>
            value={show}
            onChange={setShow}
            options={(Object.keys(SHOW) as Show[]).map((v) => ({ value: v, label: SHOW[v].label }))}
          />
        </Field>
      </div>
      {listFailed(list) ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label="Deliveries"
            stateKey="deliveries"
            rows={list.rows}
            columns={columns}
            rowKey={(d) => d.id}
            defaultSort={DEFAULT_SORT}
            manualSort
            loading={list.isPending}
            height={480}
            exportName="deliveries"
            countSuffix={
              list.total !== null && list.total > list.rows.length
                ? ` of ${formatInt(list.total)}`
                : null
            }
            emptyState={
              <EmptyState
                title={
                  query
                    ? 'No delivery matches'
                    : show === 'dead'
                      ? 'No dead letter'
                      : 'Nothing queued'
                }
              />
            }
          />
          <LoadMore
            hasNext={list.hasNextPage}
            loading={list.isFetchingNextPage}
            onLoad={() => void list.fetchNextPage()}
            label="Load more deliveries"
          />
        </>
      )}
      {dropping && (
        <ConfirmDialog
          title="Drop this dead letter?"
          description={`${word(WEBHOOK_EVENT_LABEL, dropping.event)} for ${dropping.destination} is removed for good: the receiver never gets it.`}
          confirmLabel="Drop"
          onClose={() => setDropping(null)}
          error={discard.error}
          onConfirm={async () => {
            await discard.mutateAsync({ path: { id: dropping.id } });
            setDropping(null);
            toast.show({ title: 'Dead letter dropped', tone: 'success' });
          }}
        />
      )}
    </div>
  );
}
