import { useLocation, useNavigate } from 'react-router';
import type {
  ValidityCheckView,
  ValidityOutcome,
  ValidityRefusal,
  ValidityStatus,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { usePermission } from '@/auth';
import { Badge, EmptyState, Page, PageHeader } from '@/components';
import {
  type ColumnDef,
  OperationListView,
  type SortState,
  useListUrlState,
} from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { CredentialsNav } from './CredentialsNav';
import { useValiditySearch } from './data';
import styles from './credentials.module.css';
import { paths } from '@/app/paths';

const DEFAULT_SORT: SortState = { id: 'requested_at', desc: true };

export const STATUS_LABEL: Record<ValidityStatus, string> = {
  pending: 'Waiting for a second person',
  rejected: 'Rejected',
  cancelled: 'Withdrawn',
  expired: 'Expired',
  executing: 'Being checked',
  executed: 'Checked',
  refused: 'Refused by the checker',
  failed: 'Checker failed',
};

export const STATUS_TONE = {
  pending: 'info',
  rejected: 'neutral',
  cancelled: 'neutral',
  expired: 'neutral',
  executing: 'info',
  executed: 'success',
  refused: 'warning',
  failed: 'danger',
} as const;

export const OUTCOME_LABEL: Record<ValidityOutcome, string> = {
  valid: 'Valid credential',
  not_valid: 'Not valid',
};

/** What each refusal means, in the analyst's words (nothing was checked in any of them). */
export const REFUSAL_LABEL: Record<ValidityRefusal, string> = {
  no_checker: 'No checker is configured in this deployment',
  disabled: "The checker's own switch is off",
  not_approved: 'The checker holds no recorded approval',
  not_checkable: 'Not a clear-text password with a user name',
  account_limit: 'The per-account budget is used up',
  global_limit: 'The global rate limit is reached',
  checker_failed: 'The checker failed (unreachable or timed out)',
};

export function ResultText({ check }: { check: ValidityCheckView }) {
  if (check.outcome)
    return (
      <Badge tone={check.outcome === 'valid' ? 'danger' : 'success'}>
        {OUTCOME_LABEL[check.outcome]}
      </Badge>
    );
  if (check.refusal)
    return (
      <span className={styles.muted}>{REFUSAL_LABEL[check.refusal]}: nothing was checked</span>
    );
  return <span className={styles.muted}>—</span>;
}

const VALIDITY_COLUMNS: readonly ColumnDef<ValidityCheckView>[] = [
  {
    id: 'requested_at',
    header: 'Requested (UTC)',
    value: (c) => c.requested_at,
    cell: (c) => <span className="num">{formatTimestamp(c.requested_at)}</span>,
    width: 168,
    sortDescFirst: true,
  },
  {
    id: 'username',
    header: 'User name',
    value: (c) => c.username,
    cell: (c) => <span className={styles.mono}>{c.username}</span>,
    width: 180,
    sortable: false,
    required: true,
  },
  {
    id: 'status',
    header: 'State',
    value: (c) => c.effective_status,
    cell: (c) => (
      <Badge tone={STATUS_TONE[c.effective_status]}>{STATUS_LABEL[c.effective_status]}</Badge>
    ),
    width: 210,
  },
  {
    id: 'outcome',
    header: 'Result',
    value: (c) => c.outcome ?? c.refusal ?? '',
    cell: (c) => <ResultText check={c} />,
    width: 300,
    sortable: false,
  },
  { id: 'service', header: 'Service', value: (c) => c.service, width: 90, sortable: false },
  {
    id: 'requested_by',
    header: 'Requested by',
    value: (c) => c.requested_by,
    width: 150,
    sortable: false,
  },
  {
    id: 'decided_by',
    header: 'Decided by',
    value: (c) => c.decided_by ?? '',
    cell: (c) => c.decided_by ?? '—',
    width: 150,
    sortable: false,
  },
  {
    id: 'expires_at',
    header: 'Expires (UTC)',
    value: (c) => c.expires_at,
    cell: (c) => <span className="num">{formatTimestamp(c.expires_at)}</span>,
    width: 168,
    sortDescFirst: true,
    defaultHidden: true,
  },
];

/**
 * Validity-check requests (decision D7): off by default, two people, each request audited. The
 * list needs the named grant and every read is audited, so it is asked for only when the caller
 * holds the grant. It shows the states the API reports and never implies checks are enabled.
 */
export function ValidityPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const perm = usePermission('credentials.cleartext');
  const { query, setQuery, search } = useListUrlState(VALIDITY_COLUMNS, DEFAULT_SORT, undefined, {
    allTime: true,
  });
  const result = useValiditySearch(search, perm.allowed);

  return (
    <Page>
      <PageHeader
        title="Credentials"
        description="Requests to check whether an attempted pair is a live corporate credential. Off by default (decision D7); when enabled, one person asks, a second approves, the check runs once."
      />
      <CredentialsNav />
      <p className={styles.muted} role="note">
        These are the requests the API holds, whatever the time range. A request the checker refused
        or a deployment without a checker checks nothing.
      </p>
      {!perm.allowed ? (
        <EmptyState
          title="Needs a named grant"
          description={`${perm.reason || 'Validity checks need a named grant for credentials.cleartext.'} Every read of these requests is audited.`}
        />
      ) : (
        <OperationListView
          operationId="listValidityChecks"
          label="Validity checks"
          queryLabel="Validity check query"
          placeholder="e.g. status:pending"
          noun="validity check"
          query={query}
          setQuery={setQuery}
          search={search}
          result={result}
          columns={VALIDITY_COLUMNS}
          rowKey={(c) => c.id}
          defaultSort={DEFAULT_SORT}
          onRowActivate={(c) =>
            navigate(withGlobalParams(paths.validityCheck(c.id), location.search))
          }
          rowTone={(c) => (c.outcome === 'valid' ? 'danger' : null)}
          height={360}
          empty={{
            title: 'No validity check',
            description: 'Nobody has requested a check.',
          }}
        />
      )}
    </Page>
  );
}
