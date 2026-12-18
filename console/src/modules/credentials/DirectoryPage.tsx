import type { DirectoryMatchRow, MatchClass, MatchStrength } from '@/api/schemas';
import { Badge, Field, Page, PageHeader, Select } from '@/components';
import type { HuntSpec } from '@/lib/hunt';
import {
  ApiHuntButton,
  HuntButton,
  type ColumnDef,
  EntityLink,
  OperationListView,
  type SortState,
  useListUrlState,
} from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { CredentialsNav } from './CredentialsNav';
import { useDirectoryMatchSearch } from './data';
import styles from './credentials.module.css';

const DEFAULT_SORT: SortState = { id: 'last_seen', desc: true };

export const CLASS_LABEL: Record<MatchClass, string> = {
  no_match: 'No match',
  plausible: 'Plausible name',
  disabled_or_former: 'Disabled or former',
  real_account: 'Real account',
  real_executive: 'Executive',
  real_privileged: 'Privileged',
};

const CLASS_TONE = {
  no_match: 'neutral',
  plausible: 'neutral',
  disabled_or_former: 'info',
  real_account: 'warning',
  real_executive: 'danger',
  real_privileged: 'danger',
} as const;

const STRENGTH_LABEL: Record<MatchStrength, string> = {
  exact: 'Exact',
  local_part_only: 'Local part only',
  confusable: 'Confusable',
  pattern: 'Naming pattern',
  format_variant: 'Spelling variant',
};

/** Quick account filters, ANDed to the analyst's query. */
const ACCOUNT_FILTERS = {
  all: { label: 'All matches', q: '' },
  sensitive: { label: 'Privileged or executive', q: '(privileged:true OR executive:true)' },
  privileged: { label: 'Privileged only', q: 'privileged:true' },
  executive: { label: 'Executive only', q: 'executive:true' },
  real: {
    label: 'Real accounts (any)',
    q: '(class:real_account OR class:real_privileged OR class:real_executive)',
  },
} as const;
type AccountFilter = keyof typeof ACCOUNT_FILTERS;

function flagsOf(r: DirectoryMatchRow): string[] {
  const out: string[] = [];
  if (r.flags.privileged) out.push('Privileged');
  if (r.flags.executive) out.push('Executive');
  if (r.flags.service) out.push('Service account');
  if (r.flags.disabled) out.push('Disabled');
  if (r.flags.former) out.push('Former employee');
  return out;
}

const DIRECTORY_COLUMNS: readonly ColumnDef<DirectoryMatchRow>[] = [
  {
    id: 'username',
    header: 'User name',
    value: (r) => r.username,
    cell: (r) => <span className={styles.mono}>{r.username}</span>,
    width: 200,
    required: true,
  },
  {
    id: 'domain',
    header: 'Domain',
    value: (r) => r.domain ?? '',
    cell: (r) => r.domain ?? '—',
    width: 130,
    sortable: false,
  },
  {
    id: 'class',
    header: 'Match',
    value: (r) => r.class,
    cell: (r) => <Badge tone={CLASS_TONE[r.class]}>{CLASS_LABEL[r.class]}</Badge>,
    width: 150,
  },
  {
    id: 'flags',
    header: 'Account flags',
    value: (r) => flagsOf(r),
    cell: (r) => (
      <span className={styles.meta}>
        {flagsOf(r).map((f) => (
          <Badge key={f} tone={f === 'Privileged' || f === 'Executive' ? 'danger' : 'neutral'}>
            {f}
          </Badge>
        ))}
      </span>
    ),
    width: 220,
    sortable: false,
  },
  {
    id: 'strength',
    header: 'Strength',
    value: (r) => r.strength ?? '',
    cell: (r) => (r.strength ? STRENGTH_LABEL[r.strength] : '—'),
    width: 130,
    sortable: false,
  },
  {
    id: 'attempts',
    header: 'Attempts',
    value: (r) => r.attempts,
    cell: (r) => formatInt(r.attempts),
    width: 90,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'accepted',
    header: 'Accepted',
    value: (r) => r.accepted,
    cell: (r) => (r.accepted > 0 ? <Badge tone="warning">{formatInt(r.accepted)}</Badge> : '0'),
    width: 90,
    align: 'end',
    sortDescFirst: true,
  },
  {
    id: 'source.ip',
    header: 'Sources',
    value: (r) => r.source_ips,
    cell: (r) =>
      r.source_ips.length === 1 && r.source_ips[0] ? (
        <EntityLink kind="ip" id={r.source_ips[0]} plain />
      ) : (
        `${formatInt(r.source_ips.length)} sources`
      ),
    width: 150,
    sortable: false,
  },
  {
    id: 'service',
    header: 'Services',
    value: (r) => r.services,
    cell: (r) => r.services.join(', ') || '—',
    width: 110,
    sortable: false,
  },
  {
    id: 'last_seen',
    header: 'Last attempt (UTC)',
    value: (r) => r.last_seen,
    cell: (r) => <span className="num">{formatTimestamp(r.last_seen)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'first_seen',
    header: 'First attempt (UTC)',
    value: (r) => r.first_seen,
    cell: (r) => <span className="num">{formatTimestamp(r.first_seen)}</span>,
    width: 168,
    sortDescFirst: true,
    defaultHidden: true,
  },
  {
    id: 'account',
    header: 'Accounts',
    value: (r) => r.account_ids,
    cell: (r) => <span className={styles.mono}>{r.account_ids.join(', ') || '—'}</span>,
    width: 180,
    sortable: false,
    defaultHidden: true,
  },
  {
    id: 'hunt',
    header: 'SIEM',
    value: () => '',
    // One match at a time: the API writes the hunt for the account and its sources.
    cell: (r) => (
      <ApiHuntButton
        subject={{ kind: 'directory_match', id: r.id }}
        label="Hunt"
        variant="ghost"
        ariaLabel={`Hunt in SIEM for ${r.username}`}
        description="Did this account sign in, or fail to, on real systems? The API writes the queries for the SIEM's authentication logs."
      />
    ),
    width: 100,
    sortable: false,
  },
];

/**
 * Directory matches (W2, docs/05 §2.6): attempted user names that exist in the corporate
 * directory, compared by keyed hash only (no password is read). Real, privileged and executive
 * accounts are flagged; the account filter and the query live in the URL, and the export goes
 * through the API so the identity team gets exactly the rows shown. The SIEM hunt looks for the
 * same accounts and sources in the organisation's real authentication logs: per match from the
 * API (`buildHuntQuery`, the row's "Hunt"), or over every loaded match, written here.
 */
/**
 * The SIEM hunt for the loaded matches (W2): the same accounts and sources in the organisation's
 * real authentication logs, from the first attempt to the last. The directory domain is dropped:
 * the SIEM's `user.name` holds the bare account name.
 */
export function directoryHunt(rows: readonly DirectoryMatchRow[]): HuntSpec | null {
  if (rows.length === 0) return null;
  let from = Infinity;
  let to = -Infinity;
  for (const r of rows) {
    const f = Date.parse(r.first_seen);
    const l = Date.parse(r.last_seen);
    if (Number.isFinite(f)) from = Math.min(from, f);
    if (Number.isFinite(l)) to = Math.max(to, l);
  }
  if (!Number.isFinite(from) || !Number.isFinite(to)) return null;
  return {
    title: `Directory accounts attempted on the decoys (${rows.length} loaded)`,
    accounts: rows.map((r) => r.username),
    sources: rows.flatMap((r) => r.source_ips),
    from,
    // The hunt's end is exclusive: one minute past the last attempt.
    to: to + 60_000,
  };
}

export function DirectoryPage() {
  const [accounts, setAccounts] = useSearchParamState('accounts', 'all');
  const filter: AccountFilter = accounts in ACCOUNT_FILTERS ? (accounts as AccountFilter) : 'all';
  const { query, setQuery, search } = useListUrlState(
    DIRECTORY_COLUMNS,
    DEFAULT_SORT,
    ACCOUNT_FILTERS[filter].q || undefined,
  );
  const result = useDirectoryMatchSearch(search);
  const hunt = directoryHunt(result.rows);

  return (
    <Page>
      <PageHeader
        title="Credentials"
        description="Attempted user names that exist in the corporate directory. Names are compared by keyed hash; no password is read. Hand privileged and executive hits to the identity team."
      />
      <CredentialsNav />
      <OperationListView
        operationId="listDirectoryMatches"
        label="Directory matches"
        queryLabel="Directory match query"
        placeholder="e.g. class:real_privileged accepted>0"
        noun="directory match"
        query={query}
        setQuery={setQuery}
        search={search}
        result={result}
        columns={DIRECTORY_COLUMNS}
        rowKey={(r) => r.id}
        defaultSort={DEFAULT_SORT}
        rowTone={(r) =>
          r.flags.privileged || r.flags.executive ? 'danger' : r.accepted > 0 ? 'warning' : null
        }
        controls={
          <>
            <Field label="Accounts">
              <Select<AccountFilter>
                options={Object.entries(ACCOUNT_FILTERS).map(([value, f]) => ({
                  value: value as AccountFilter,
                  label: f.label,
                }))}
                value={filter}
                onChange={(v) => setAccounts(v === 'all' ? '' : v)}
                size="sm"
              />
            </Field>
            <HuntButton
              label="Hunt the loaded matches"
              spec={() => hunt ?? { title: 'No match', from: 0, to: 0 }}
              disabled={!hunt}
              title={
                hunt
                  ? 'The same accounts and sources in the real authentication logs (written here: the API hunts one match at a time, from its row)'
                  : 'No match loaded'
              }
              description="Did the same accounts sign in, or fail to, on real systems? Runs in the SIEM, over the matches loaded on this page."
            />
          </>
        }
        empty={{
          title: 'No directory match',
          description: 'No attempted name matches the directory in this time range.',
        }}
      />
    </Page>
  );
}
