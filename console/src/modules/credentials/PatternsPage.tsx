import { Link, useLocation } from 'react-router';
import type { CredentialPattern, PatternKind, PatternVariant } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { Badge, Button, Card, Page, PageHeader, SeverityBadge } from '@/components';
import { EntityLink, type ColumnDef, type SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { CredentialsNav } from './CredentialsNav';
import { ListView, useListUrlState } from './ListView';
import { usePatternSearch } from './data';
import { credentialPaths } from './paths';
import styles from './credentials.module.css';

const DEFAULT_SORT: SortState = { id: 'detected_at', desc: true };

export const KIND_LABEL: Record<PatternKind, string> = {
  password_spraying: 'Password spraying',
  brute_force: 'Brute force',
  credential_stuffing: 'Credential stuffing',
  default_credentials: 'Default credentials',
  credential_reuse: 'Credential reuse',
  shared_wordlist: 'Shared word list',
};

export const VARIANT_LABEL: Record<PatternVariant, string> = {
  burst: 'Burst',
  low_and_slow: 'Low and slow',
  distributed: 'Distributed',
};

const PATTERN_COLUMNS: readonly ColumnDef<CredentialPattern>[] = [
  {
    id: 'detected_at',
    header: 'Detected (UTC)',
    value: (p) => p.detected_at,
    cell: (p) => <span className="num">{formatTimestamp(p.detected_at)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'kind',
    header: 'Pattern',
    value: (p) => p.kind,
    cell: (p) => (
      <span className={styles.meta}>
        <strong>{KIND_LABEL[p.kind]}</strong>
        {p.variant && <Badge tone="neutral">{VARIANT_LABEL[p.variant]}</Badge>}
      </span>
    ),
    width: 250,
    required: true,
  },
  {
    id: 'severity',
    header: 'Severity',
    value: (p) => p.severity,
    cell: (p) => <SeverityBadge severity={p.severity} />,
    width: 110,
    sortDescFirst: true,
  },
  {
    id: 'targets',
    header: 'Targets',
    value: (p) =>
      p.privileged_targeted ? 'privileged' : p.real_accounts_targeted ? 'real accounts' : '',
    cell: (p) =>
      p.privileged_targeted ? (
        <Badge tone="danger">Privileged or executive</Badge>
      ) : p.real_accounts_targeted ? (
        <Badge tone="warning">Real accounts</Badge>
      ) : (
        '—'
      ),
    width: 190,
    sortable: false,
  },
  {
    id: 'attempts',
    header: 'Attempts',
    value: (p) => p.attempts,
    cell: (p) => formatInt(p.attempts),
    width: 90,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'distinct_users',
    header: 'Names',
    value: (p) => p.distinct_users,
    cell: (p) => formatInt(p.distinct_users),
    width: 80,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'distinct_secrets',
    header: 'Secrets',
    value: (p) => p.distinct_secrets,
    cell: (p) => formatInt(p.distinct_secrets),
    width: 80,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'source.ip',
    header: 'Sources',
    value: (p) => p.source_ips ?? [],
    cell: (p) => {
      const ips = p.source_ips ?? [];
      return ips.length === 1 && ips[0] ? (
        <EntityLink kind="ip" id={ips[0]} plain />
      ) : (
        `${formatInt(ips.length)} sources`
      );
    },
    width: 150,
    sortable: false,
  },
  {
    id: 'service',
    header: 'Services',
    value: (p) => p.services ?? [],
    cell: (p) => (p.services ?? []).join(', ') || '—',
    width: 120,
    sortable: false,
  },
];

function PatternDetail({ p, onClose }: { p: CredentialPattern; onClose: () => void }) {
  const { search } = useLocation();
  return (
    <Card
      title={`${KIND_LABEL[p.kind]} · ${formatTimestamp(p.detected_at)}`}
      subtitle={
        p.window_start && p.window_end
          ? `Window ${formatTimestamp(p.window_start)} to ${formatTimestamp(p.window_end)}`
          : undefined
      }
      actions={
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      }
    >
      <div className={styles.grid2}>
        <dl className={styles.dl}>
          <dt>User names</dt>
          <dd>
            <ul className={styles.chips} aria-label="User names attempted">
              {(p.usernames ?? []).map((u) => (
                <li key={u} className={styles.mono}>
                  {u}
                </li>
              ))}
            </ul>
          </dd>
          <dt>Secrets (keyed hashes)</dt>
          <dd>
            <ul className={styles.plainList} aria-label="Secret hashes">
              {(p.secret_hashes ?? []).map((h) => (
                <li key={h}>
                  <Link
                    to={withGlobalParams(credentialPaths.attemptsQuery(`secret_hash:${h}`), search)}
                    className={styles.mono}
                  >
                    {h.slice(0, 16)}…
                  </Link>
                </li>
              ))}
            </ul>
          </dd>
          <dt>Sources</dt>
          <dd className={styles.meta}>
            {(p.source_ips ?? []).map((ip) => (
              <EntityLink key={ip} kind="ip" id={ip} />
            ))}
          </dd>
          <dt>Decoys</dt>
          <dd className={styles.meta}>
            {(p.decoys ?? []).map((d) => (
              <EntityLink key={d} kind="decoy" id={d} />
            ))}
          </dd>
          <dt>Products</dt>
          <dd>{(p.products ?? []).join(', ') || '—'}</dd>
        </dl>
        <div>
          <p className={styles.muted}>Supporting attempts, most recent last</p>
          <ol className={styles.plainList} aria-label="Pattern evidence">
            {(p.evidence ?? []).map((e, i) => (
              <li key={`${e.observed_at}:${i}`}>
                <span className="num">{formatTimestamp(e.observed_at)}</span>{' '}
                {e.attempt_id && (
                  <Link to={withGlobalParams(credentialPaths.attempt(e.attempt_id), search)}>
                    attempt
                  </Link>
                )}
                {e.attempt_id && e.session_id ? ' · ' : ''}
                {e.session_id && (
                  <Link to={withGlobalParams(paths.session(e.session_id), search)}>session</Link>
                )}
              </li>
            ))}
          </ol>
        </div>
      </div>
    </Card>
  );
}

/**
 * Spraying and stuffing patterns (docs/05 §2.6): credential intelligence findings with their
 * window, the names and keyed hashes involved, and the attempts behind them. Picking a row opens
 * it below the table (`pattern=` in the URL).
 */
export function PatternsPage() {
  const { query, setQuery, search } = useListUrlState(PATTERN_COLUMNS, DEFAULT_SORT);
  const [picked, setPicked] = useSearchParamState('pattern', '');
  const result = usePatternSearch(search);
  const current = result.rows.find((p) => p.id === picked) ?? null;

  return (
    <Page>
      <PageHeader
        title="Credentials"
        description="Spraying, brute force, stuffing, default credentials, reuse and shared word lists, as credential intelligence detects them."
      />
      <CredentialsNav />
      <ListView
        operationId="listCredentialPatterns"
        label="Credential patterns"
        queryLabel="Pattern query"
        placeholder="e.g. kind:password_spraying privileged_targeted:true"
        noun="pattern"
        query={query}
        setQuery={setQuery}
        search={search}
        result={result}
        columns={PATTERN_COLUMNS}
        rowKey={(p) => p.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(p) => setPicked(p.id)}
        currentRowKey={current?.id ?? null}
        rowTone={(p) =>
          p.privileged_targeted ? 'danger' : p.real_accounts_targeted ? 'warning' : null
        }
        height={420}
        empty={{ title: 'No pattern matches', description: 'Nothing detected in this time range.' }}
      />
      {current && <PatternDetail p={current} onClose={() => setPicked('')} />}
    </Page>
  );
}
