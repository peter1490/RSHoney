import { PackagePlus } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router';
import type { DisclosureView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useTimeRange } from '@/app/time';
import { useOperationAccess } from '@/auth';
import { Button } from '@/components';
import { useTableUrlState, type SortState } from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { DISCLOSURE_COLUMNS } from './columns';
import { useDisclosures, useSharingFields } from './data';
import { ListView } from './ListView';
import { NewDisclosureDialog } from './NewDisclosureDialog';
import { parseSessions, sharingPaths } from './paths';
import styles from './sharing.module.css';

const DEFAULT_SORT: SortState = { id: 'requested_at', desc: true };
const NOVELTY = /^nov_[0-7][0-9a-hjkmnp-tv-z]{25}$/;

/**
 * Disclosure packages for a vendor or a CERT (W7): built from a novelty candidate and its
 * sessions, reviewed (what it contains, what was withheld), then approved by a second person.
 * Opened with `new=1` (and `novelty`, `session`) it starts the builder pre-filled.
 */
export function DisclosuresTab() {
  const navigate = useNavigate();
  const location = useLocation();
  const { now } = useTimeRange();
  const [params, setSearch] = useSearchParams();
  const [query, setQuery] = useSearchParamState('disclosures.q', '', { replace: false });
  const { sort } = useTableUrlState('disclosures', DISCLOSURE_COLUMNS, DEFAULT_SORT);
  const search = useMemo(
    () => ({ q: query, sort: formatSortParam(sort) ?? undefined }),
    [query, sort],
  );
  const result = useDisclosures(search);
  const fields = useSharingFields('listDisclosures');
  const canCreate = useOperationAccess('createDisclosure');
  const [building, setBuilding] = useState(false);
  const fromUrl = params.get('new') === '1';
  const novelty = params.get('novelty');
  const prefill = useMemo(
    () => ({
      novelty: novelty && NOVELTY.test(novelty) ? novelty : null,
      sessions: parseSessions(params),
    }),
    [novelty, params],
  );

  const close = () => {
    setBuilding(false);
    if (fromUrl) {
      const p = new URLSearchParams(params);
      for (const k of ['new', 'novelty', 'session']) p.delete(k);
      setSearch(p, { replace: true });
    }
  };

  return (
    <>
      <div className={styles.toolbar}>
        <span className={styles.muted}>
          A package is held inside the organisation until a second person approves it.
        </span>
        <Button
          variant="primary"
          size="sm"
          icon={<PackagePlus size={14} aria-hidden="true" />}
          disabled={!canCreate.allowed}
          title={canCreate.allowed ? undefined : canCreate.reason}
          onClick={() => setBuilding(true)}
        >
          Build a disclosure package
        </Button>
      </div>
      <ListView
        label="Disclosures"
        noun="disclosure"
        stateKey="disclosures"
        query={query}
        onQuery={setQuery}
        placeholder="e.g. state:pending_approval recipient_kind:vendor"
        fields={fields.fields}
        result={result}
        columns={DISCLOSURE_COLUMNS}
        defaultSort={DEFAULT_SORT}
        rowKey={(d) => d.id}
        onRowActivate={(d: DisclosureView) =>
          navigate(withGlobalParams(sharingPaths.disclosure(d.id), location.search))
        }
        rowTone={(d) => (d.effective_state === 'pending_approval' ? 'warning' : null)}
        emptyTitle="No disclosure matches"
        emptyDescription={query ? 'Change the query.' : 'No disclosure package has been built.'}
      />
      {(building || (fromUrl && canCreate.allowed)) && (
        <NewDisclosureDialog
          prefill={prefill}
          now={now}
          onClose={close}
          onCreated={(id) => {
            setBuilding(false);
            navigate(withGlobalParams(sharingPaths.disclosure(id), location.search));
          }}
        />
      )}
    </>
  );
}
