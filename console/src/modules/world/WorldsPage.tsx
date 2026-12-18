import { Building2 } from 'lucide-react';
import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { fieldProblemsOf, isApiError, type ListItem } from '@/api';
import type * as S from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useTimeRange } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  Page,
  PageHeader,
  TextInput,
  Textarea,
  describeError,
} from '@/components';
import {
  DataTable,
  QueryBar,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { hashString } from '@/lib/random';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { useCreateWorld, useWorldFields, useWorlds } from './data';
import styles from './world.module.css';
import { paths } from '@/app/paths';

type WorldRow = ListItem<'listWorlds'>;

const SORT: SortState = { id: 'organisation', desc: false };

export const WORLD_COLUMNS: readonly ColumnDef<WorldRow>[] = [
  {
    id: 'organisation',
    header: 'Organisation',
    value: (w) => w.spec.organisation_name,
    cell: (w) => <Link to={paths.worldDetail(w.id)}>{w.spec.organisation_name}</Link>,
    width: 260,
    required: true,
  },
  {
    id: 'slug',
    header: 'Slug',
    value: (w) => w.spec.slug,
    cell: (w) => <span className="mono">{w.spec.slug}</span>,
    width: 200,
  },
  { id: 'sector', header: 'Sector', value: (w) => w.spec.sector, width: 130 },
  { id: 'country', header: 'Country', value: (w) => w.spec.country, width: 90 },
  {
    id: 'people',
    header: 'People',
    value: (w) => w.spec.people,
    align: 'end',
    sortDescFirst: true,
    width: 100,
  },
  {
    id: 'sites',
    header: 'Sites',
    value: (w) => w.spec.sites,
    align: 'end',
    sortDescFirst: true,
    width: 90,
  },
  {
    id: 'domains',
    header: 'Domains',
    value: (w) => (w.spec.domains ?? []).join(', '),
    cell: (w) => <span className="mono">{(w.spec.domains ?? []).join(', ')}</span>,
    sortable: false,
    width: 280,
  },
  {
    id: 'updated_at',
    header: 'Changed (UTC)',
    value: (w) => w.meta.updated_at,
    cell: (w) => <span className="num">{formatTimestamp(w.meta.updated_at)}</span>,
    sortDescFirst: true,
    width: 170,
  },
];

const SLUG = /^[a-z0-9][a-z0-9-]{0,63}$/;

function slugOf(name: string): string {
  return name
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

function lines(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((l) => l.trim())
    .filter((l) => l !== '');
}

/**
 * A new fictional organisation: the minimum the builder needs. The API applies the world rules
 * before saving: a domain that is not fictional is refused at its line.
 */
function CreateWorldDialog({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const { now } = useTimeRange();
  const create = useCreateWorld();
  const access = useOperationAccess('createWorld');
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [sector, setSector] = useState('');
  const [country, setCountry] = useState('');
  const [people, setPeople] = useState('500');
  const [sites, setSites] = useState('3');
  const [domains, setDomains] = useState('');
  const effectiveSlug = slug || slugOf(name);
  const err = create.error;
  const fieldErrors = fieldProblemsOf(err);
  const errorOf = (prefix: string) =>
    fieldErrors
      .filter((f) => f.field === prefix || f.field.startsWith(`${prefix}.`))
      .map((f) => f.message)
      .join('; ') || undefined;
  const ready = access.allowed && name.trim() !== '' && SLUG.test(effectiveSlug);

  const submit = async () => {
    if (!ready) return;
    const def: S.WorldDefinition = {
      organisation_name: name.trim(),
      slug: effectiveSlug,
      sector: sector.trim(),
      country: country.trim(),
      people: Number(people),
      sites: Number(sites),
      seed: hashString(effectiveSlug),
      reference_time: new Date(now).toISOString(),
      domains: lines(domains),
    };
    try {
      const r = await create.mutateAsync({ body: def });
      onClose();
      navigate(paths.worldDetail(r.body.id));
    } catch {
      // Shown in the dialog.
    }
  };

  const known = ['organisation_name', 'slug', 'sector', 'country', 'people', 'sites'];
  const other = fieldErrors.filter(
    (f) => !known.includes(f.field) && !f.field.startsWith('domains'),
  );
  return (
    <Dialog
      open
      onClose={onClose}
      title="Create a fictional organisation"
      description="Every domain must be under a reserved name (example, test, invalid…) or registered for deception. The builder fills in the rest."
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ready}
            title={!access.allowed ? access.reason : undefined}
            loading={create.isPending}
            onClick={() => void submit()}
          >
            Create world
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="Organisation name" error={errorOf('organisation_name')}>
          <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
        </Field>
        <Field
          label="Slug"
          hint="Builder identifier personas refer to; it cannot change later."
          error={errorOf('slug')}
        >
          <TextInput
            mono
            value={effectiveSlug}
            onChange={(e) => setSlug(e.target.value)}
            maxLength={64}
          />
        </Field>
        <div className={styles.grid2}>
          <Field label="Sector pack" error={errorOf('sector')}>
            <TextInput value={sector} onChange={(e) => setSector(e.target.value)} />
          </Field>
          <Field label="Country pack" hint="Two lower-case letters." error={errorOf('country')}>
            <TextInput value={country} onChange={(e) => setCountry(e.target.value)} maxLength={2} />
          </Field>
          <Field label="People" error={errorOf('people')}>
            <TextInput type="number" value={people} onChange={(e) => setPeople(e.target.value)} />
          </Field>
          <Field label="Sites" error={errorOf('sites')}>
            <TextInput type="number" value={sites} onChange={(e) => setSites(e.target.value)} />
          </Field>
        </div>
        <Field label="Public domains" hint="One per line." error={errorOf('domains')}>
          <Textarea value={domains} onChange={(e) => setDomains(e.target.value)} rows={3} />
        </Field>
        {err && (other.length > 0 || fieldErrors.length === 0) && (
          <div className={styles.danger} role="alert">
            <p>{describeError(err)}</p>
            {other.length > 0 && (
              <ul className={styles.list}>
                {other.map((f) => (
                  <li key={`${f.field}:${f.message}`}>
                    <span className="mono">{f.field}</span>: {f.message}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </form>
    </Dialog>
  );
}

/** Fictional organisations the world builder turns into decoy content (docs/05 §2.10). */
export function WorldsPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const access = useOperationAccess('createWorld');
  const [q, setQ] = useSearchParamState('q', '', { replace: false });
  const [creating, setCreating] = useState(false);
  const { sort } = useTableUrlState('w', WORLD_COLUMNS, SORT);
  const fields = useWorldFields();
  const list = useWorlds({ q, sort: formatSortParam(sort) ?? undefined });
  const filterErrors =
    isApiError(list.error) && list.error.code === 'invalid_filter' ? list.error.fieldErrors : [];
  return (
    <Page>
      <PageHeader
        title="World builder"
        description="Fictional organisations behind the personas: their names, domains, ranges and products, checked so that no real person or domain ever appears."
        actions={
          <Button
            variant="primary"
            icon={<Building2 size={14} aria-hidden="true" />}
            disabled={!access.allowed}
            title={!access.allowed ? access.reason : undefined}
            onClick={() => setCreating(true)}
          >
            Create world
          </Button>
        }
      />
      <div className={styles.panel}>
        <QueryBar
          value={q}
          onSubmit={setQ}
          fields={fields.fields}
          busy={list.isFetching}
          label="World query"
          placeholder="e.g. sector:retail people:>1000"
        />
        {filterErrors.length > 0 && (
          <ul className={styles.errors} role="alert" aria-label="World query errors">
            {filterErrors.map((e, i) => (
              <li key={i}>{e.message}</li>
            ))}
          </ul>
        )}
        {list.isError && list.rows.length === 0 && filterErrors.length === 0 ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} />
        ) : (
          <>
            <DataTable
              label="Worlds"
              rows={list.rows}
              columns={WORLD_COLUMNS}
              rowKey={(w) => w.id}
              stateKey="w"
              defaultSort={SORT}
              manualSort
              loading={list.isPending}
              onRowActivate={(w) =>
                navigate(withGlobalParams(paths.worldDetail(w.id), location.search))
              }
              height={420}
              exportName="worlds"
              countSuffix={
                list.total !== null && list.total > list.rows.length
                  ? ` of ${formatInt(list.total)}`
                  : null
              }
              emptyState={<EmptyState title="No world matches" />}
            />
            {list.hasNextPage && (
              <div className={styles.rowEnd}>
                <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>
                  Load more worlds
                </Button>
              </div>
            )}
          </>
        )}
      </div>
      {creating && <CreateWorldDialog onClose={() => setCreating(false)} />}
    </Page>
  );
}
