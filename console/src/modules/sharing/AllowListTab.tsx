import { Plus } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { AllowView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import { Button } from '@/components';
import { ListView, type SortState, useTableUrlState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { AllowEntryDialog } from './AllowEntryDialog';
import { ALLOW_COLUMNS } from './columns';
import { useAllowEntries, useListsRefusal, useSharingFields } from './data';
import styles from './sharing.module.css';
import { ListsRefusedBanner } from './ui';

const DEFAULT_SORT: SortState = { id: 'created_at', desc: true };

/**
 * The allow-list (docs/05 §2.12): research scanners, content-delivery networks, shared egress, our
 * own and our partners' ranges. Every submission to any feed is checked against it by the API; a
 * match is refused with the entry named.
 */
export function AllowListTab() {
  const [query, setQuery] = useSearchParamState('allow.q', '', { replace: false });
  const { sort } = useTableUrlState('allow', ALLOW_COLUMNS, DEFAULT_SORT);
  const search = useMemo(
    () => ({ q: query, sort: formatSortParam(sort) ?? undefined }),
    [query, sort],
  );
  const result = useAllowEntries(search);
  const held = useListsRefusal();
  const fields = useSharingFields('listAllowEntries');
  const canCreate = useOperationAccess('createAllowEntry');
  const [adding, setAdding] = useState(false);
  const [open, setOpen] = useState<AllowView | null>(null);

  return (
    <>
      <ListsRefusedBanner refused={result.rows.find((r) => r.refused)?.refused ?? held} />
      <div className={styles.toolbar}>
        <span className={styles.muted}>
          Values on this list are never published: the API refuses them in every feed.
        </span>
        <Button
          variant="primary"
          size="sm"
          icon={<Plus size={14} aria-hidden="true" />}
          disabled={!canCreate.allowed}
          title={canCreate.allowed ? undefined : canCreate.reason}
          onClick={() => setAdding(true)}
        >
          Add to the allow-list
        </Button>
      </div>
      <ListView
        label="Allow-list"
        noun="entry"
        stateKey="allow"
        query={query}
        onQuery={setQuery}
        placeholder="e.g. category:research_scanner kind:network"
        fields={fields.fields}
        result={result}
        columns={ALLOW_COLUMNS}
        defaultSort={DEFAULT_SORT}
        rowKey={(a) => a.id}
        onRowActivate={setOpen}
        emptyTitle="No allow-list entry matches"
        emptyDescription={query ? 'Change the query.' : 'The allow-list is empty.'}
      />
      {adding && <AllowEntryDialog onClose={() => setAdding(false)} />}
      {open && <AllowEntryDialog key={open.id} current={open} onClose={() => setOpen(null)} />}
    </>
  );
}
