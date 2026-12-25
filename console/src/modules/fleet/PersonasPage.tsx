import { useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import type { Persona, PersonaFinding, PersonaView, PersonaWritten } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  ChangeError,
  ConfirmDialog,
  Dialog,
  ErrorState,
  Field,
  KeyValues,
  Page,
  PageHeader,
  Skeleton,
  Textarea,
  useToast,
} from '@/components';
import type { ColumnDef, SortState } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import {
  useCheckPersona,
  useCreatePersona,
  useDecoyLookup,
  useDeletePersona,
  usePersona,
  usePersonas,
  useReplacePersona,
} from './data';
import { FleetListView, useFleetListState } from './FleetList';
import { needsAttention, PublicationResult } from './PublicationResult';
import { FleetNav, LifecycleBadge, isStale, styles } from './ui';
import { paths } from '@/app/paths';

const DEFAULT_SORT: SortState = { id: 'persona', desc: false };

const COLUMNS: ColumnDef<PersonaView>[] = [
  { id: 'persona', header: 'Persona', value: (p) => p.spec.persona, width: 260, required: true },
  {
    id: 'host',
    header: 'Host name',
    value: (p) => p.spec.host.fqdn ?? p.spec.host.hostname,
    width: 260,
    sortable: false,
  },
  {
    id: 'os',
    header: 'Operating system',
    value: (p) => `${p.spec.os.name} ${p.spec.os.version}`,
    width: 240,
    sortable: false,
  },
  {
    id: 'org',
    header: 'Organisation',
    value: (p) => p.spec.world?.organisation ?? p.spec.world?.id ?? '',
    width: 180,
    sortable: false,
  },
  {
    id: 'timezone',
    header: 'Time zone',
    value: (p) => p.spec.timezone,
    width: 140,
    sortable: false,
  },
  {
    id: 'id',
    header: 'Persona id',
    value: (p) => p.id,
    cell: (p) => <span className="mono">{p.id}</span>,
    width: 260,
  },
];

/** A starting point for a new persona; every value is a placeholder to replace. */
const NEW_PERSONA: Persona = {
  persona: 'example-org-host-1',
  host: { hostname: 'host-1', dns_domain: 'example-org.example' },
  os: { family: 'linux', name: 'Example OS (illustrative)', version: '1.0' },
  timezone: 'UTC',
  install_date: '2025-01-01T00:00:00Z',
  last_boot: '2026-01-01T00:00:00Z',
  accounts: [],
  addresses: [],
};

/** Personas (docs/02 §3): the identities decoys present; one persona per decoy. */
export function PersonasPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const access = useOperationAccess('createPersona');
  const [creating, setCreating] = useState(false);
  const list = useFleetListState('listPersonas', COLUMNS, DEFAULT_SORT);
  const result = usePersonas(list.search);
  return (
    <Page>
      <PageHeader
        title="Personas"
        description="The identity a decoy presents: host names, operating system, accounts and facts. A persona is used by one decoy at a time."
        actions={
          <Button
            variant="primary"
            disabled={!access.allowed}
            title={access.allowed ? undefined : access.reason}
            onClick={() => setCreating(true)}
          >
            New persona
          </Button>
        }
      />
      <FleetNav />
      <FleetListView
        label="Personas"
        state={list}
        result={result}
        columns={COLUMNS}
        rowKey={(p) => p.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(p) => navigate(withGlobalParams(paths.persona(p.id), location.search))}
        placeholder="e.g. persona:lakeside* timezone:Europe/Paris"
        emptyTitle="No persona"
        exportName="personas"
        noun="personas"
      />
      {creating && (
        <PersonaDialog
          onClose={() => setCreating(false)}
          onSaved={(p) => navigate(withGlobalParams(paths.persona(p.id), location.search))}
        />
      )}
    </Page>
  );
}

/** Parses a persona typed as JSON (the API validates it). */
export function parsePersona(text: string): { persona: Persona | null; error: string | null } {
  try {
    const v: unknown = JSON.parse(text);
    if (typeof v !== 'object' || v === null || Array.isArray(v))
      return { persona: null, error: 'Expected a JSON object' };
    return { persona: v as Persona, error: null };
  } catch (e) {
    return { persona: null, error: e instanceof Error ? e.message : 'Not JSON' };
  }
}

function PersonaDialog({
  current,
  etag,
  onClose,
  onSaved,
}: {
  current?: PersonaView;
  etag?: string;
  onClose: () => void;
  onSaved?: (p: PersonaView) => void;
}) {
  const create = useCreatePersona();
  const replace = useReplacePersona();
  const toast = useToast();
  const [text, setText] = useState(() =>
    JSON.stringify(current ? current.spec : NEW_PERSONA, null, 2),
  );
  const parsed = parsePersona(text);
  const m = current ? replace : create;
  const [written, setWritten] = useState<PersonaWritten | null>(null);
  const submit = async () => {
    if (!parsed.persona) return;
    try {
      if (current && etag) {
        const res = await replace.mutateAsync({
          path: { id: current.id },
          body: { ...parsed.persona, id: current.id },
          ifMatch: etag,
        });
        onSaved?.(res.body);
        if (needsAttention(res.body)) return setWritten(res.body);
        const publication = res.body.publication;
        toast.show({
          title: `${res.body.spec.persona} saved`,
          description: publication
            ? `Published as generation ${formatInt(publication.generation)}. Fleet health shows what farm nodes report.`
            : 'No deployed decoy uses it: nothing to publish.',
          tone: 'success',
        });
      } else {
        const res = await create.mutateAsync({ body: parsed.persona });
        onSaved?.(res.body);
        toast.show({ title: `${res.body.spec.persona} saved`, tone: 'success' });
      }
      onClose();
    } catch {
      // Shown from the mutation's error.
    }
  };
  if (written)
    return (
      <Dialog
        open
        onClose={onClose}
        title="Persona saved"
        size="md"
        footer={
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        }
      >
        <PublicationResult result={written} recorded="Persona saved" retry="It is tried again." />
      </Dialog>
    );
  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? `Edit ${current.spec.persona}` : 'New persona'}
      description="The persona as JSON. Facts an attacker can compare (boot time, patch level, certificates) must agree with each other: run the check after saving."
      size="xl"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!parsed.persona}
            loading={m.isPending}
            onClick={() => void submit()}
          >
            Save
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
        <Field label="Persona (JSON)" error={parsed.error ?? undefined}>
          <Textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={20}
            className="mono"
            spellCheck={false}
          />
        </Field>
        <ChangeError error={m.error} label="Change refused" />
        {isStale(m.error) && (
          <p className={styles.small} style={{ margin: 0 }}>
            Close the dialog: the page reloads the persona.
          </p>
        )}
      </form>
    </Dialog>
  );
}

function Findings({ findings }: { findings: readonly PersonaFinding[] }) {
  if (findings.length === 0)
    return (
      <p className={styles.success} role="status">
        The persona is consistent.
      </p>
    );
  return (
    <ul className={styles.list} aria-label="Persona findings">
      {findings.map((f, i) => (
        <li key={`${f.code}-${i}`}>
          <Badge tone={f.severity === 'error' ? 'danger' : 'warning'}>{f.severity}</Badge>{' '}
          <span className="mono">{f.path}</span>: <span>{f.message}</span>
        </li>
      ))}
    </ul>
  );
}

/** One persona: identity, accounts, facts, the decoy using it, and the consistency check. */
export function PersonaPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const resource = usePersona(id);
  const decoys = useDecoyLookup(id ? `persona:${quoteValue(id)}` : '');
  const check = useCheckPersona();
  const replaceAccess = useOperationAccess('replacePersona');
  const deleteAccess = useOperationAccess('deletePersona');
  const checkAccess = useOperationAccess('checkPersona');
  const remove = useDeletePersona();
  const [findings, setFindings] = useState<PersonaFinding[] | null>(null);
  const [open, setOpen] = useState<'edit' | 'delete' | null>(null);
  const link = (to: string) => withGlobalParams(to, location.search);
  const crumbs = [
    { label: 'Fleet', to: link(paths.fleet) },
    { label: 'Personas', to: link(paths.personas) },
  ];
  const view = resource.data?.body ?? null;
  const etag = resource.data?.etag ?? view?.meta.etag ?? '';
  if (resource.isPending)
    return (
      <Page>
        <PageHeader title="Persona" breadcrumbs={crumbs} />
        <Skeleton height={300} />
      </Page>
    );
  if (!view)
    return (
      <Page>
        <PageHeader title="Persona" breadcrumbs={[...crumbs, { label: id }]} />
        <ErrorState error={resource.error} onRetry={() => void resource.refetch()} />
      </Page>
    );
  const p = view.spec;
  const users = (decoys.data?.items ?? []).filter((d) => d.spec.persona === view.id);
  const runCheck = async () => {
    setFindings(null);
    try {
      const res = await check.mutateAsync({ path: { id: view.id } });
      setFindings(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };
  return (
    <Page>
      <PageHeader
        title={p.persona}
        breadcrumbs={[...crumbs, { label: p.persona }]}
        actions={
          <div className={styles.row}>
            <Button
              disabled={!checkAccess.allowed}
              title={checkAccess.allowed ? undefined : checkAccess.reason}
              loading={check.isPending}
              onClick={() => void runCheck()}
            >
              Check consistency
            </Button>
            <Button
              disabled={!replaceAccess.allowed}
              title={replaceAccess.allowed ? undefined : replaceAccess.reason}
              onClick={() => setOpen('edit')}
            >
              Edit
            </Button>
            <Button
              variant="danger"
              disabled={!deleteAccess.allowed}
              title={deleteAccess.allowed ? undefined : deleteAccess.reason}
              onClick={() => {
                remove.reset();
                setOpen('delete');
              }}
            >
              Delete
            </Button>
          </div>
        }
      />
      <FleetNav />
      {(findings || check.error) && (
        <Card title="Consistency check">
          {findings ? (
            <Findings findings={findings} />
          ) : (
            <ChangeError error={check.error} label="Check failed" />
          )}
        </Card>
      )}
      <div className={styles.grid2}>
        <Card title="Identity">
          <KeyValues
            label="Identity"
            items={[
              ['Host name', p.host.hostname],
              ['Fully qualified name', p.host.fqdn ?? '—'],
              ['DNS domain', p.host.dns_domain ?? '—'],
              ['Operating system', `${p.os.name} ${p.os.version}`],
              [
                'Patch level',
                p.patch
                  ? `${p.patch.level} (installed ${formatTimestamp(p.patch.installed)})`
                  : '—',
              ],
              ['Installed', formatTimestamp(p.install_date)],
              ['Last boot', formatTimestamp(p.last_boot)],
              ['Time zone', p.timezone],
              ['Organisation', p.world?.organisation ?? p.world?.id ?? '—'],
            ]}
          />
        </Card>
        <Card title="Used by">
          {users.length === 0 ? (
            <p className={styles.muted}>No decoy uses this persona.</p>
          ) : (
            <ul className={styles.list} aria-label="Decoys using the persona">
              {users.map((d) => (
                <li key={d.id}>
                  <Link to={link(paths.decoy(d.id))}>{d.spec.name ?? d.id}</Link>{' '}
                  <LifecycleBadge state={d.spec.lifecycle} />
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Accounts" subtitle="Honey accounts accept the password attackers find.">
          {(p.accounts ?? []).length === 0 ? (
            <p className={styles.muted}>No account.</p>
          ) : (
            <table className={styles.table} aria-label="Accounts">
              <thead>
                <tr>
                  <th scope="col">User name</th>
                  <th scope="col">Role</th>
                  <th scope="col">Honey</th>
                  <th scope="col">Password</th>
                </tr>
              </thead>
              <tbody>
                {(p.accounts ?? []).map((a, i) => (
                  <tr key={`${a.username}-${i}`}>
                    <td className="mono">{a.domain ? `${a.domain}\\${a.username}` : a.username}</td>
                    <td>{a.role}</td>
                    <td>{a.honey ? 'Yes' : 'No'}</td>
                    <td className="mono">{a.password ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="Facts">
          {Object.keys(p.facts ?? {}).length === 0 ? (
            <p className={styles.muted}>No product-specific fact.</p>
          ) : (
            <pre className={styles.code} tabIndex={0} role="region" aria-label="Facts as JSON">
              {JSON.stringify(p.facts, null, 2)}
            </pre>
          )}
        </Card>
      </div>
      {open === 'edit' && (
        <PersonaDialog
          current={view}
          etag={etag}
          onClose={() => {
            setOpen(null);
            void resource.refetch();
          }}
        />
      )}
      {open === 'delete' && (
        <ConfirmDialog
          title={`Delete ${p.persona}`}
          description="Refused while a decoy uses it."
          confirmLabel="Delete"
          onConfirm={async () => {
            await remove.mutateAsync({ path: { id: view.id }, ifMatch: etag });
            toast.show({ title: `${p.persona} deleted`, tone: 'success' });
            navigate(link(paths.personas));
          }}
          onClose={() => setOpen(null)}
          error={remove.error}
        />
      )}
    </Page>
  );
}
