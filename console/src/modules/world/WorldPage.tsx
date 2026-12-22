import { FileCog, ShieldCheck } from 'lucide-react';
import { Fragment, useState } from 'react';
import { Link, useParams } from 'react-router';
import { isApiError, type SuccessBody } from '@/api';
import type * as S from '@/api/schemas';
import { paths, type WorldTab } from '@/app/paths';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  EmptyState,
  ErrorState,
  Field,
  Page,
  PageHeader,
  SkeletonText,
  TabPanel,
  Tabs,
  TextInput,
  Textarea,
  describeError,
  NotConfiguredNotice,
} from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { CONTENT_KINDS } from './catalog';
import { useCheckWorld, useGenerateContent, useWorld } from './data';
import { DefinitionForm } from './DefinitionForm';
import styles from './world.module.css';
import { personaOfPath } from './fields';

type WorldDetail = SuccessBody<'getWorld'>;

const TABS: { id: WorldTab; label: string }[] = [
  { id: 'definition', label: 'Definition' },
  { id: 'check', label: 'Consistency check' },
  { id: 'content', label: 'Content' },
  { id: 'personas', label: 'Personas' },
];

function isTab(v: string): v is WorldTab {
  return TABS.some((t) => t.id === v);
}

function words(v: string): string {
  return v.replace(/_/g, ' ');
}

function SeverityBadge({ severity }: { severity: string }) {
  return severity === 'error' ? (
    <Badge tone="danger">Error</Badge>
  ) : severity === 'warning' ? (
    <Badge tone="warning">Warning</Badge>
  ) : (
    <Badge>Info</Badge>
  );
}

/** A finding's path as a link: to the field of the definition, or to the persona's sheet. */
export function FindingPath({ worldId, path }: { worldId: string; path: string }) {
  const persona = personaOfPath(path);
  const to = persona
    ? paths.personaFactSheet(persona)
    : /^[a-z_]+(\.\d+(\.[a-z_]+)?)?$/.test(path)
      ? paths.worldDetail(worldId, 'definition', path)
      : null;
  return to ? (
    <Link to={to} className="mono">
      {path}
    </Link>
  ) : (
    <span className="mono">{path}</span>
  );
}

function Findings({ worldId, check }: { worldId: string; check: S.WorldCheck }) {
  return (
    <div className={styles.form}>
      {check.blocking ? (
        <p className={styles.danger} role="status">
          {formatInt(check.errors)} error-level findings block saving, generating content and
          deploying this world.
        </p>
      ) : (
        <p className={styles.success} role="status">
          No error-level finding: the world can be saved, generated and deployed.
        </p>
      )}
      <p className={styles.muted}>
        Checked {formatTimestamp(check.checked_at)} by {check.checked_by}, revision {check.revision}
        , {formatInt(check.personas_checked)} personas, {formatInt(check.warnings)} warnings
        {check.truncated ? ' (more findings than listed)' : ''}.
      </p>
      {check.findings.length === 0 ? (
        <EmptyState title="No finding" />
      ) : (
        <table className={styles.table} aria-label="Findings">
          <thead>
            <tr>
              <th scope="col">Severity</th>
              <th scope="col">Rule</th>
              <th scope="col">Where</th>
              <th scope="col">Why</th>
            </tr>
          </thead>
          <tbody>
            {check.findings.map((f, i) => (
              <tr key={`${f.rule}:${f.path}:${i}`}>
                <td>
                  <SeverityBadge severity={f.severity} />
                </td>
                <td className="mono">{f.rule}</td>
                <td>
                  <FindingPath worldId={worldId} path={f.path} />
                </td>
                <td>{f.message}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function CheckTab({ world, onChecked }: { world: WorldDetail; onChecked: () => void }) {
  const run = useCheckWorld();
  const access = useOperationAccess('checkWorld');
  const [result, setResult] = useState<S.WorldCheck | null>(null);
  const check = result ?? world.status.last_check ?? null;
  const go = async () => {
    try {
      const r = await run.mutateAsync({ path: { id: world.id } });
      setResult(r.body);
      onChecked();
    } catch {
      // Shown below.
    }
  };
  return (
    <div className={styles.panel}>
      <div className={styles.row}>
        <Button
          variant="primary"
          icon={<ShieldCheck size={14} aria-hidden="true" />}
          disabled={!access.allowed}
          title={!access.allowed ? access.reason : undefined}
          loading={run.isPending}
          onClick={() => void go()}
        >
          Run the check
        </Button>
        <span className={styles.muted}>
          The rules over the definition and every persona claiming it, plus the builder’s checker
          over generated content. The check is recorded and audited.
        </span>
      </div>
      {run.error && (
        <p className={styles.danger} role="alert">
          {describeError(run.error)}
        </p>
      )}
      {check ? (
        <Findings worldId={world.id} check={check} />
      ) : (
        <EmptyState title="Never checked" description="Run the check to see the findings." />
      )}
    </div>
  );
}

function ContentTab({ world }: { world: WorldDetail }) {
  const generate = useGenerateContent();
  const access = useOperationAccess('generateWorldContent');
  const [kinds, setKinds] = useState<S.ContentKind[]>([]);
  const [refresh, setRefresh] = useState('');
  const [reason, setReason] = useState('');
  const [job, setJob] = useState<S.ContentJob | null>(null);
  const err = generate.error;
  const go = async () => {
    setJob(null);
    try {
      const r = await generate.mutateAsync({
        path: { id: world.id },
        body: {
          kinds,
          refresh_to: refresh ? `${refresh}T00:00:00Z` : null,
          reason: reason.trim() || null,
        },
      });
      setJob(r.body);
    } catch {
      // Shown below.
    }
  };
  const gen = world.status.generated ?? null;
  return (
    <div className={styles.panel}>
      <Card title="Generate content">
        <NotConfiguredNotice operation="generateWorldContent" />
        <form
          className={styles.form}
          onSubmit={(e) => {
            e.preventDefault();
            void go();
          }}
        >
          <fieldset className={styles.fieldset}>
            <legend>What to generate (every kind when none is ticked)</legend>
            <div className={styles.row}>
              {CONTENT_KINDS.map((k) => (
                <Checkbox
                  key={k}
                  label={words(k)}
                  checked={kinds.includes(k)}
                  onChange={(e) =>
                    setKinds((cur) => (e.target.checked ? [...cur, k] : cur.filter((x) => x !== k)))
                  }
                />
              ))}
            </div>
          </fieldset>
          <div className={styles.grid2}>
            <Field
              label="Refresh to (optional)"
              hint="Advance the world's now, appending only (at most 400 days)."
              error={
                isApiError(err)
                  ? err.fieldErrors.find((f) => f.field === 'refresh_to')?.message
                  : undefined
              }
            >
              <TextInput type="date" value={refresh} onChange={(e) => setRefresh(e.target.value)} />
            </Field>
            <Field label="Reason (optional)" hint="At most 500 characters.">
              <Textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={2}
                maxLength={500}
              />
            </Field>
          </div>
          <div className={styles.row}>
            <Button
              variant="primary"
              icon={<FileCog size={14} aria-hidden="true" />}
              disabled={!access.allowed}
              title={!access.allowed ? access.reason : undefined}
              loading={generate.isPending}
              onClick={() => void go()}
            >
              Generate content
            </Button>
          </div>
          {job && (
            <p className={styles.success} role="status">
              Content job <span className="mono">{job.id}</span> {job.state} for revision{' '}
              {job.world_revision}
              {job.kinds.length ? ` (${job.kinds.map(words).join(', ')})` : ' (every kind)'}. The
              builder generates, freezes and checks it; the jobs below show its progress.
            </p>
          )}
          {err && !(isApiError(err) && err.fieldErrors.some((f) => f.field === 'refresh_to')) && (
            <div className={styles.danger} role="alert">
              <p>
                {isApiError(err) && err.code === 'policy_violation'
                  ? 'Generation is refused while the world rules find errors:'
                  : describeError(err)}
              </p>
              {isApiError(err) && err.fieldErrors.length > 0 && (
                <ul className={styles.list}>
                  {err.fieldErrors.map((f) => (
                    <li key={`${f.field}:${f.message}`}>
                      <FindingPath worldId={world.id} path={f.field} />: {f.message}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </form>
      </Card>
      {gen ? (
        <Card title="Generated world" subtitle={`Generated ${formatTimestamp(gen.generated_at)}`}>
          <dl className={styles.facts}>
            <dt>Frozen world</dt>
            <dd className="mono">{gen.frozen_sha256}</dd>
            <dt>From revision</dt>
            <dd>{gen.world_revision}</dd>
            {Object.entries(gen.counts ?? {}).map(([k, v]) => (
              <Fragment key={k}>
                <dt>{words(k)}</dt>
                <dd>{formatInt(v)}</dd>
              </Fragment>
            ))}
          </dl>
          {(gen.findings ?? []).length > 0 && (
            <ul className={styles.list} aria-label="Builder findings">
              {(gen.findings ?? []).map((f, i) => (
                <li key={i}>
                  <SeverityBadge severity={f.severity} /> <span className="mono">{f.rule}</span> at{' '}
                  <span className="mono">{f.path}</span>: {f.message}
                </li>
              ))}
            </ul>
          )}
        </Card>
      ) : (
        <EmptyState title="No content generated yet" />
      )}
      {world.status.jobs.length > 0 && (
        <table className={styles.table} aria-label="Content jobs">
          <thead>
            <tr>
              <th scope="col">Job</th>
              <th scope="col">State</th>
              <th scope="col">Kinds</th>
              <th scope="col">Revision</th>
              <th scope="col">Queued (UTC)</th>
              <th scope="col">By</th>
            </tr>
          </thead>
          <tbody>
            {world.status.jobs.map((j) => (
              <tr key={j.id}>
                <td className="mono">{j.id}</td>
                <td>{j.state}</td>
                <td>{j.kinds.length ? j.kinds.map(words).join(', ') : 'every kind'}</td>
                <td>{j.world_revision}</td>
                <td className="num">{formatTimestamp(j.queued_at)}</td>
                <td>{j.queued_by}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function PersonasTab({ world }: { world: WorldDetail }) {
  if (world.status.personas.length === 0)
    return <EmptyState title="No persona claims this world" />;
  return (
    <div className={styles.panel}>
      <table className={styles.table} aria-label="Personas claiming this world">
        <thead>
          <tr>
            <th scope="col">Persona</th>
            <th scope="col">Host name</th>
            <th scope="col">Fact sheet</th>
          </tr>
        </thead>
        <tbody>
          {world.status.personas.map((p) => (
            <tr key={p.id}>
              <td className="mono">{p.persona}</td>
              <td className="mono">{p.hostname}</td>
              <td>
                <Link to={paths.personaFactSheet(p.id)}>Fact sheet of {p.persona}</Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** One fictional organisation: its definition, its consistency check, content and personas. */
export function WorldPage() {
  const { id = '' } = useParams();
  const q = useWorld(id);
  const [raw] = useSearchParamState('tab', 'definition');
  const setParams = useSetSearchParams();
  const tab: WorldTab = isTab(raw) ? raw : 'definition';
  const world = q.data?.body ?? null;
  const etag = q.data?.etag ?? world?.meta.etag ?? null;
  const breadcrumbs = [
    { label: 'World builder', to: paths.world },
    { label: world?.spec.organisation_name ?? id },
  ];
  if (q.isError)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={breadcrumbs} />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );
  if (!world)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={breadcrumbs} />
        <SkeletonText lines={8} />
      </Page>
    );
  const check = world.status.last_check;
  return (
    <Page>
      <PageHeader
        title={world.spec.organisation_name}
        breadcrumbs={breadcrumbs}
        meta={
          <span className={styles.row}>
            <span className="mono">{world.spec.slug}</span>
            <Badge>Revision {world.meta.revision}</Badge>
            {check &&
              (check.blocking ? (
                <Badge tone="danger">Blocked by {formatInt(check.errors)} errors</Badge>
              ) : (
                <Badge tone="success">Last check clean</Badge>
              ))}
          </span>
        }
      />
      <Tabs
        label="World views"
        idPrefix="world"
        tabs={TABS}
        value={tab}
        onChange={(t) => setParams({ tab: t === 'definition' ? null : t, field: null }, false)}
      />
      <TabPanel idPrefix="world" tabId={tab}>
        {tab === 'definition' && (
          <div className={styles.panel}>
            <DefinitionForm
              key={world.meta.revision}
              world={world}
              etag={etag}
              onStale={() => void q.refetch()}
            />
          </div>
        )}
        {tab === 'check' && <CheckTab world={world} onChecked={() => void q.refetch()} />}
        {tab === 'content' && <ContentTab world={world} />}
        {tab === 'personas' && <PersonasTab world={world} />}
      </TabPanel>
    </Page>
  );
}
