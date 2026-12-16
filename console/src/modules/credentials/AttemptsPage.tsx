import { useMemo } from 'react';
import { useLocation, useNavigate } from 'react-router';
import type { CredentialAttempt } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { Badge, Card, Page, PageHeader } from '@/components';
import { BarList, EntityLink, type ColumnDef, type SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import { CredentialsNav } from './CredentialsNav';
import { ListView, useListUrlState } from './ListView';
import { useAttemptSearch } from './data';
import { credentialPaths } from './paths';
import styles from './credentials.module.css';

const DEFAULT_SORT: SortState = { id: 'at', desc: true };
const TOP = 8;

/** The keyed hash, shortened for a table cell. */
export function HashText({ hash }: { hash: string | null | undefined }) {
  if (!hash) return <span className={styles.muted}>—</span>;
  return (
    <span className={styles.mono} title={`Keyed hash ${hash}`}>
      {hash.slice(0, 12)}…
    </span>
  );
}

/** Columns of the attempt list; ids are `listCredentialAttempts` catalog fields. */
export const ATTEMPT_COLUMNS: readonly ColumnDef<CredentialAttempt>[] = [
  {
    id: 'at',
    header: 'Time (UTC)',
    value: (a) => a.at,
    cell: (a) => <span className="num">{formatTimestamp(a.at)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'username',
    header: 'User name',
    value: (a) => a.username,
    // Attacker-typed: plain text only.
    cell: (a) => (
      <span className={styles.meta}>
        <span className={styles.mono}>{a.username}</span>
        {a.honey_account && <Badge tone="danger">Honey account</Badge>}
      </span>
    ),
    width: 220,
    required: true,
  },
  {
    id: 'domain',
    header: 'Domain',
    value: (a) => a.domain ?? '',
    cell: (a) => a.domain ?? '—',
    width: 130,
    sortable: false,
  },
  {
    id: 'secret_hash',
    header: 'Secret (keyed hash)',
    value: (a) => a.secret_hash ?? '',
    cell: (a) => <HashText hash={a.secret_hash} />,
    width: 160,
    sortable: false,
  },
  {
    id: 'result',
    header: 'Result',
    value: (a) => a.result,
    cell: (a) =>
      a.result === 'accepted' ? <Badge tone="warning">Accepted</Badge> : <span>{a.result}</span>,
    width: 100,
    sortable: false,
  },
  { id: 'service', header: 'Service', value: (a) => a.service, width: 90 },
  {
    id: 'decoy',
    header: 'Decoy',
    value: (a) => a.decoy_id ?? '',
    cell: (a) => (a.decoy_id ? <EntityLink kind="decoy" id={a.decoy_id} plain /> : '—'),
    width: 170,
    sortable: false,
  },
  {
    id: 'source.ip',
    header: 'Source',
    value: (a) => a.source_ip ?? '',
    cell: (a) => (a.source_ip ? <EntityLink kind="ip" id={a.source_ip} plain /> : '—'),
    width: 150,
  },
  {
    id: 'mechanism',
    header: 'Mechanism',
    value: (a) => a.mechanism,
    width: 100,
    sortable: false,
    defaultHidden: true,
  },
  {
    id: 'secret_kind',
    header: 'Secret form',
    value: (a) => a.secret_kind,
    width: 120,
    sortable: false,
    defaultHidden: true,
  },
  {
    id: 'session',
    header: 'Session',
    value: (a) => a.session_id,
    cell: (a) => <EntityLink kind="session" id={a.session_id} plain />,
    width: 260,
    sortable: false,
    defaultHidden: true,
  },
];

function countBy(rows: readonly CredentialAttempt[], key: (a: CredentialAttempt) => string | null) {
  const counts = new Map<string, number>();
  for (const r of rows) {
    const k = key(r);
    if (k) counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, TOP);
}

/**
 * Credential attempts (docs/05 §2.6): user names and keyed hashes of the secrets, never the clear
 * text. The breakdowns count the attempts loaded so far, by decoy and by service, and each bar
 * filters the list. Query and sort live in the URL.
 */
export function AttemptsPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { query, setQuery, search } = useListUrlState(ATTEMPT_COLUMNS, DEFAULT_SORT);
  const result = useAttemptSearch(search);
  const byDecoy = useMemo(() => countBy(result.rows, (a) => a.decoy_id ?? null), [result.rows]);
  const byService = useMemo(() => countBy(result.rows, (a) => a.service), [result.rows]);
  const filterTo = (q: string) =>
    withGlobalParams(credentialPaths.attemptsQuery(q), location.search);

  return (
    <Page>
      <PageHeader
        title="Credentials"
        description="What attackers tried: user names, keyed hashes of the secrets and how the decoys answered. Clear text only under a named grant, from an attempt's page."
      />
      <CredentialsNav />
      <ListView
        operationId="listCredentialAttempts"
        label="Credential attempts"
        queryLabel="Attempt query"
        placeholder="e.g. username:administrator result:accepted service:smb"
        noun="attempt"
        query={query}
        setQuery={setQuery}
        search={search}
        result={result}
        columns={ATTEMPT_COLUMNS}
        rowKey={(a) => a.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(a) =>
          navigate(withGlobalParams(credentialPaths.attempt(a.id), location.search))
        }
        rowTone={(a) => (a.honey_account ? 'danger' : a.result === 'accepted' ? 'warning' : null)}
        empty={{
          title: 'No attempt matches',
          description: 'No credential attempt in this time range.',
        }}
      />
      {result.rows.length > 0 && (
        <div className={styles.grid2}>
          <Card
            title="By decoy"
            subtitle={`Among the ${formatInt(result.rows.length)} attempts loaded`}
          >
            <BarList
              label="Attempts by decoy"
              items={byDecoy.map(([id, n]) => ({
                key: id,
                label: <span className={styles.mono}>{id}</span>,
                text: id,
                value: n,
                to: filterTo(`decoy:${quoteValue(id)}`),
              }))}
            />
          </Card>
          <Card
            title="By service"
            subtitle={`Among the ${formatInt(result.rows.length)} attempts loaded`}
          >
            <BarList
              label="Attempts by service"
              items={byService.map(([service, n]) => ({
                key: service,
                label: service,
                value: n,
                to: filterTo(`service:${quoteValue(service)}`),
              }))}
            />
          </Card>
        </div>
      )}
    </Page>
  );
}
