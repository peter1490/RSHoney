import type { HoneyCredential } from '@/api/schemas';
import { Badge, Page, PageHeader } from '@/components';
import {
  type ColumnDef,
  EntityLink,
  OperationListView,
  type SortState,
  useListUrlState,
} from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { CredentialsNav } from './CredentialsNav';
import { useHoneySearch } from './data';
import styles from './credentials.module.css';

const DEFAULT_SORT: SortState = { id: 'planted_on', desc: true };
const IP = /^[0-9a-f:.]+$/i;

const HONEY_COLUMNS: readonly ColumnDef<HoneyCredential>[] = [
  {
    id: 'username',
    header: 'User name',
    value: (h) => h.username,
    cell: (h) => <span className={styles.mono}>{h.username}</span>,
    width: 180,
    required: true,
  },
  {
    id: 'domain',
    header: 'Domain',
    value: (h) => h.domain ?? '',
    cell: (h) => h.domain ?? '—',
    width: 130,
    sortable: false,
  },
  {
    id: 'planted_at',
    header: 'Planted at',
    value: (h) => h.planted_at,
    width: 280,
    sortable: false,
  },
  {
    id: 'planted_on',
    header: 'Planted (UTC)',
    value: (h) => h.planted_on,
    cell: (h) => <span className="num">{formatTimestamp(h.planted_on)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'uses',
    header: 'Uses',
    value: (h) => h.uses ?? 0,
    cell: (h) => ((h.uses ?? 0) > 0 ? <Badge tone="danger">{formatInt(h.uses ?? 0)}</Badge> : '0'),
    width: 76,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'partial_uses',
    header: 'Partial uses',
    value: (h) => h.partial_uses ?? 0,
    cell: (h) => formatInt(h.partial_uses ?? 0),
    width: 100,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'last_used_at',
    header: 'Last use (UTC)',
    value: (h) => h.last_used_at ?? '',
    cell: (h) => (
      <span className="num">{h.last_used_at ? formatTimestamp(h.last_used_at) : '—'}</span>
    ),
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'used_on',
    header: 'Used on',
    value: (h) => h.used_on ?? [],
    cell: (h) => (
      <span className={styles.meta}>
        <span>{(h.used_on ?? []).slice(0, 3).join(', ') || '—'}</span>
        {(h.used_on ?? []).length > 3 && (
          <span className={styles.muted}>+{formatInt((h.used_on ?? []).length - 3)}</span>
        )}
      </span>
    ),
    width: 320,
    sortable: false,
  },
  {
    id: 'used_from',
    header: 'Used from',
    value: (h) => h.used_from ?? [],
    cell: (h) => {
      const from = h.used_from ?? [];
      return from.length === 1 && from[0] && IP.test(from[0]) ? (
        <EntityLink kind="ip" id={from[0]} plain />
      ) : (
        `${formatInt(from.length)} sources`
      );
    },
    width: 140,
    sortable: false,
  },
  {
    id: 'decoy',
    header: 'Planted on decoy',
    value: (h) => h.decoy_id ?? '',
    cell: (h) => (h.decoy_id ? <EntityLink kind="decoy" id={h.decoy_id} plain /> : '—'),
    width: 170,
    sortable: false,
    defaultHidden: true,
  },
  {
    id: 'campaign',
    header: 'Campaign',
    value: (h) => h.campaign ?? '',
    width: 180,
    sortable: false,
    defaultHidden: true,
  },
];

/**
 * Honey credentials (docs/05 §2.6): where each planted credential lives and where it was used.
 * The secret is never served here; planted values belong to the honeytokens module's audited
 * reveal.
 */
export function HoneyPage() {
  const { query, setQuery, search } = useListUrlState(HONEY_COLUMNS, DEFAULT_SORT, undefined, {
    allTime: true,
  });
  const result = useHoneySearch(search);

  return (
    <Page>
      <PageHeader
        title="Credentials"
        description="Every planted credential, whatever the time range, and where it was used. A use anywhere is an intrusion signal; a use on a production system is an incident."
      />
      <CredentialsNav />
      <OperationListView
        operationId="listHoneyCredentials"
        label="Honey credentials"
        queryLabel="Honey credential query"
        placeholder="e.g. uses>0 used_from:203.0.113.0/24"
        noun="honey credential"
        query={query}
        setQuery={setQuery}
        search={search}
        result={result}
        columns={HONEY_COLUMNS}
        rowKey={(h) => h.id}
        defaultSort={DEFAULT_SORT}
        rowTone={(h) =>
          (h.uses ?? 0) > 0 ? 'danger' : (h.partial_uses ?? 0) > 0 ? 'warning' : null
        }
        empty={{
          title: 'No honey credential',
          description: 'No credential has been planted yet.',
        }}
      />
    </Page>
  );
}
