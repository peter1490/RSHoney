import { KeyRound, Plus, Send, Trash2 } from 'lucide-react';
import { useMemo, useState, type ReactNode } from 'react';
import { useLocation } from 'react-router';
import { isApiError, useNotConfigured } from '@/api';
import type { OperationId } from '@/api/contract';
import type {
  Delivery,
  KnownScanner,
  KnownScannerView,
  MaintenanceWindow,
  MaintenanceWindowView,
  NotificationRoute,
  NotificationRouteView,
  NotifyReason,
  RouteChannel,
  Severity,
  Suppression,
  SuppressionKind,
  SuppressionView,
  WebhookEvent,
  WebhookSpec,
  WebhookView,
  WebhookWithSecret,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useClock, useNowTicking } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Checkbox,
  ConfirmDialog,
  CopyButton,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  LoadMore,
  Page,
  PageHeader,
  Select,
  SeverityBadge,
  SkeletonText,
  TabPanel,
  Tabs,
  Textarea,
  TextInput,
  useToast,
  NotConfiguredNotice,
} from '@/components';
import { SEVERITIES, SEVERITY_LABEL, SEVERITY_RANK, isOneOf } from '@/domain/vocab';
import {
  DataTable,
  EntityLink,
  useTableUrlState,
  type ColumnDef,
  type SortState,
} from '@/investigation';
import { formatSortParam } from '@/investigation/DataTable/useTableUrlState';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import styles from './alerting.module.css';
import {
  useListFields,
  useRoute,
  useRouteMutations,
  useRoutes,
  useScanner,
  useScannerMutations,
  useScanners,
  useSuppression,
  useSuppressionMutations,
  useSuppressions,
  useWebhook,
  useWebhookMutations,
  useWebhookSecrets,
  useWebhooks,
  useWindow,
  useWindowMutations,
  useWindows,
  useConfigRefusal,
} from './data';
import {
  AlertingNav,
  ListQuery,
  RefusedBanner,
  StateBadge,
  InForceBadge,
  WarningBanner,
  fieldError,
  fromLocalInput,
  listFailed,
  otherErrors,
  refusedIn,
  warningIn,
  writeToast,
  splitList,
  toLocalInput,
} from './ui';
import {
  NOTIFY_REASONS,
  NOTIFY_REASON_LABEL,
  ROUTE_CHANNELS,
  ROUTE_CHANNEL_LABEL,
  SUPPRESSION_KINDS,
  SUPPRESSION_KIND_LABEL,
  WEBHOOK_EVENTS,
  WEBHOOK_EVENT_LABEL,
} from './vocab';
import {
  CalendarFields,
  DigestFields,
  MAX_SEVERITY_CHOICES,
  RateLimitFields,
  calendarBody,
  calendarDraft,
  describeCalendar,
  describeDigest,
  describeMaxSeverity,
  describeRate,
  digestBody,
  digestDraft,
  rateBody,
  rateDraft,
} from './schedule';
import { paths, type RoutingTab } from '@/app/paths';
import { GatedButton } from '@/components/access';

const DAY = 86_400_000;
const TABS: readonly { id: RoutingTab; label: string }[] = [
  { id: 'routes', label: 'Notification routes' },
  { id: 'webhooks', label: 'Webhooks' },
  { id: 'suppressions', label: 'Suppressions' },
  { id: 'scanners', label: 'Known scanners' },
  { id: 'windows', label: 'Maintenance windows' },
];
const SEVERITY_OPTIONS = SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }));
const CREATED_DESC: SortState = { id: 'created_at', desc: true };

// --- Shared pieces of the tabs ------------------------------------------------------------

interface Current<V> {
  view: V;
  id: string;
  etag: string;
}

/**
 * The dialog of one object: a form, Save (create or replace with `If-Match`), and Delete behind
 * a confirmation. A 412 reloads the object and says so.
 */
function SpecDialog({
  title,
  description,
  editing,
  saving,
  error,
  shown,
  canSave,
  onSave,
  deleteOperation,
  deleting,
  deleteError,
  deleteTitle,
  onDelete,
  onClose,
  notice,
  saveOperation,
  children,
}: {
  title: string;
  /** What Save calls: the server's refusal of it is remembered for the page. */
  saveOperation: OperationId;
  description?: ReactNode;
  notice?: string | null;
  editing: boolean;
  saving: boolean;
  error: unknown;
  shown: readonly string[];
  canSave: boolean;
  onSave: () => void;
  deleteOperation?: OperationId;
  deleting?: boolean;
  deleteError?: unknown;
  deleteTitle?: string;
  onDelete?: () => void;
  onClose: () => void;
  children: ReactNode;
}) {
  const [confirm, setConfirm] = useState(false);
  const general =
    isApiError(error) && error.isPreconditionFailed ? null : otherErrors(error, shown);
  // Nothing on the server applies it: saving again would be refused again. What it said is kept
  // for the life of the page, so a dialog opened again does not offer the same save.
  const known = useNotConfigured(saveOperation);
  const refused = known !== null || (isApiError(error) && error.isNotConfigured);
  if (confirm && onDelete)
    return (
      <ConfirmDialog
        title={deleteTitle ?? 'Delete this?'}
        description="This cannot be undone."
        confirmLabel="Delete"
        busy={deleting}
        error={otherErrors(deleteError, [])}
        onConfirm={onDelete}
        onClose={() => setConfirm(false)}
      />
    );
  return (
    <Dialog
      open
      onClose={onClose}
      title={title}
      description={description}
      size="md"
      footer={
        <>
          {editing && deleteOperation && onDelete && (
            <GatedButton
              operation={deleteOperation}
              variant="danger"
              icon={<Trash2 size={14} aria-hidden="true" />}
              onClick={() => setConfirm(true)}
            >
              Delete
            </GatedButton>
          )}
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={saving}
            disabled={!canSave || refused}
            onClick={onSave}
          >
            {editing ? 'Save' : 'Create'}
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          if (canSave) onSave();
        }}
      >
        {notice && (
          <p role="alert" className={styles.errors}>
            {notice}
          </p>
        )}
        {children}
        {general && (
          <p role="alert" className={styles.errors}>
            {general}
          </p>
        )}
        {known && !general && (
          <p role="alert" className={styles.errors}>
            Not configured on this server: {known.detail}
          </p>
        )}
      </form>
    </Dialog>
  );
}

const STALE = 'This object changed since it was opened. It was reloaded: check it and save again.';

/** Reloads the edited object after a 412 and keeps saying why across the reload. */
interface EditContext {
  reload: () => unknown;
  notice: string | null;
}

/** Loads the object being edited (`?edit=<id>`) before showing its dialog. */
function Loader<V>({
  res,
  onClose,
  children,
}: {
  res: {
    isPending: boolean;
    isError: boolean;
    error: unknown;
    refetch: () => unknown;
    data?: { body: V; etag: string | null };
  };
  onClose: () => void;
  children: (view: V, etag: string | null, edit: EditContext) => ReactNode;
}) {
  const [stale, setStale] = useState(false);
  const edit: EditContext = {
    reload: () => {
      setStale(true);
      return res.refetch();
    },
    notice: stale ? STALE : null,
  };
  if (res.isPending || res.isError || !res.data)
    return (
      <Dialog open onClose={onClose} title="Loading…" size="sm">
        {res.isError ? (
          <ErrorState error={res.error} onRetry={() => void res.refetch()} compact />
        ) : (
          <SkeletonText lines={4} />
        )}
      </Dialog>
    );
  return <>{children(res.data.body, res.data.etag, edit)}</>;
}

/** List state of one tab: query and sort in the URL (`<tab>.sort`), edited id, new. */
function useTabState<Row>(tab: RoutingTab, columns: ColumnDef<Row>[], defaultSort = CREATED_DESC) {
  const [query, setQuery] = useSearchParamState('q', '', { replace: false });
  const [editing] = useSearchParamState('edit', '');
  const [creating] = useSearchParamState('new', '');
  const setParams = useSetSearchParams();
  const { sort } = useTableUrlState(tab, columns, defaultSort);
  return {
    query,
    setQuery,
    editing,
    creating: creating === '1',
    sort: formatSortParam(sort) ?? undefined,
    defaultSort,
    open: (id: string) => setParams({ edit: id, new: null }, false),
    create: () => setParams({ new: '1', edit: null }, false),
    close: () => setParams({ new: null, edit: null }),
  };
}

function TabList<Row extends { id: string }>({
  tab,
  label,
  noun,
  list,
  columns,
  state,
  fields,
  placeholder,
  createOperation,
  createLabel,
}: {
  tab: RoutingTab;
  label: string;
  noun: string;
  list: {
    rows: Row[];
    total: number | null;
    isPending: boolean;
    isFetching: boolean;
    isError: boolean;
    error: unknown;
    refetch: () => unknown;
    hasNextPage: boolean;
    fetchNextPage: () => unknown;
    isFetchingNextPage: boolean;
  };
  columns: ColumnDef<Row>[];
  state: ReturnType<typeof useTabState<Row>>;
  fields: ReturnType<typeof useListFields>['fields'];
  placeholder: string;
  createOperation: OperationId;
  createLabel: string;
}) {
  const config = useConfigRefusal();
  return (
    <div className={styles.stack}>
      {/* The engines load no webhook. */}
      <RefusedBanner refused={tab === 'webhooks' ? null : (refusedIn(list.rows) ?? config)} />
      <WarningBanner warning={warningIn(list.rows)} />
      <NotConfiguredNotice operation={createOperation} />
      <div className={styles.row} style={{ justifyContent: 'space-between' }}>
        <div style={{ flex: 1, minWidth: 280 }}>
          <ListQuery
            label={`${label} query`}
            value={state.query}
            onSubmit={state.setQuery}
            fields={fields}
            placeholder={placeholder}
            busy={list.isFetching}
            error={list.error}
          />
        </div>
        <GatedButton
          operation={createOperation}
          variant="primary"
          icon={<Plus size={14} aria-hidden="true" />}
          onClick={state.create}
        >
          {createLabel}
        </GatedButton>
      </div>
      {listFailed(list) ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : (
        <>
          <DataTable
            label={label}
            stateKey={tab}
            rows={list.rows}
            columns={columns}
            rowKey={(r) => r.id}
            defaultSort={state.defaultSort}
            manualSort
            loading={list.isPending}
            onRowActivate={(r) => state.open(r.id)}
            height={420}
            exportName={tab}
            countSuffix={
              list.total !== null && list.total > list.rows.length
                ? ` of ${formatInt(list.total)}`
                : null
            }
            emptyState={
              <EmptyState title={state.query ? `No ${noun} matches` : `No ${noun} yet`} />
            }
          />
          <LoadMore
            hasNext={list.hasNextPage}
            loading={list.isFetchingNextPage}
            onLoad={() => void list.fetchNextPage()}
            label={`Load more ${noun}s`}
          />
        </>
      )}
    </div>
  );
}

const createdColumn = <R extends { meta: { created_at: string } }>(): ColumnDef<R> => ({
  id: 'created_at',
  header: 'Created (UTC)',
  value: (r) => r.meta.created_at,
  cell: (r) => <span className="num">{formatTimestamp(r.meta.created_at)}</span>,
  width: 168,
  sortDescFirst: true,
});

function enabledBadge(
  enabled: boolean | null | undefined,
  {
    refused,
    running,
    expired,
    silences,
  }: {
    refused?: string | null | undefined;
    running?: boolean;
    expired?: boolean;
    silences?: boolean;
  } = {},
) {
  return (
    <StateBadge
      {...(running !== undefined && { running })}
      enabled={enabled !== false}
      refused={!!refused}
      expired={expired ?? false}
      silences={silences ?? false}
    />
  );
}

/** Saves through `save`, closing on success; a 412 reloads the object. */
async function attempt(
  save: () => Promise<unknown>,
  done: () => void,
  reload: (() => unknown) | null,
  toast: ReturnType<typeof useToast>,
  title: string,
  /** What the engines refuse, as last read: a deletion's answer says nothing. */
  refused: string | null = null,
) {
  try {
    const answer = (await save()) as
      { body?: { warning?: string | null; refused?: string | null } } | undefined;
    toast.show(writeToast(title, answer?.body?.refused ?? refused));
    // Accepted, and worth telling its author about: it stays until it is read.
    const warning = answer?.body?.warning;
    if (warning)
      toast.show({ title: 'Warning', description: warning, tone: 'warning', durationMs: 0 });
    done();
  } catch (err) {
    if (isApiError(err) && err.isPreconditionFailed) void reload?.();
  }
}

// --- Notification routes ------------------------------------------------------------------

function RouteDialog({
  current,
  onClose,
  reload,
  notice,
}: {
  notice?: string | null;
  current: Current<NotificationRouteView> | null;
  onClose: () => void;
  reload: (() => unknown) | null;
}) {
  const m = useRouteMutations();
  const toast = useToast();
  const refused = useConfigRefusal();
  const spec = current?.view.spec;
  const [name, setName] = useState(spec?.name ?? '');
  const [channel, setChannel] = useState<RouteChannel>(spec?.channel ?? 'siem');
  const [min, setMin] = useState<Severity>(spec?.min_severity ?? 'high');
  const [notify, setNotify] = useState<NotifyReason[]>(spec?.notify_on ?? ['opened']);
  const [rules, setRules] = useState((spec?.rules ?? []).join(', '));
  const [exclude, setExclude] = useState((spec?.exclude_rules ?? []).join(', '));
  const [integration, setIntegration] = useState(spec?.integration ?? '');
  const [enabled, setEnabled] = useState(spec?.enabled !== false);
  const [rate, setRate] = useState(() => rateDraft(spec?.rate_limit));
  const [digest, setDigest] = useState(() => digestDraft(spec?.digest));
  const err = current ? m.replace.error : m.create.error;
  const rateLimit = rateBody(rate);
  const digestSpec = digestBody(digest);
  const save = () => {
    if (rateLimit === undefined || digestSpec === undefined) return;
    const body: NotificationRoute = {
      name: name.trim(),
      channel,
      min_severity: min,
      notify_on: notify,
      rules: splitList(rules),
      exclude_rules: splitList(exclude),
      integration: integration.trim() || null,
      enabled,
      rate_limit: rateLimit,
      digest: digestSpec,
    };
    void attempt(
      () => m.save(body, current ? { id: current.id, etag: current.etag } : null),
      onClose,
      reload,
      toast,
      current ? 'Route saved' : 'Route created',
      refused,
    );
  };
  return (
    <SpecDialog
      notice={notice}
      title={current ? `Route ${current.view.spec.name}` : 'New notification route'}
      description="Alerts at or above the severity floor are sent to this destination."
      editing={!!current}
      saving={m.create.isPending || m.replace.isPending}
      error={err}
      shown={['name', 'integration', 'rate_limit', 'digest']}
      canSave={name.trim() !== '' && rateLimit !== undefined && digestSpec !== undefined}
      onSave={save}
      saveOperation={current ? 'replaceNotificationRoute' : 'createNotificationRoute'}
      deleteOperation="deleteNotificationRoute"
      deleting={m.remove.isPending}
      deleteError={m.remove.error}
      deleteTitle="Delete this route?"
      onDelete={
        current
          ? () =>
              void attempt(
                () => m.deleteOne(current.id, current.etag),
                onClose,
                reload,
                toast,
                'Route deleted',
                refused,
              )
          : undefined
      }
      onClose={onClose}
    >
      <Field
        label="Name"
        hint="a-z 0-9 _ - (at most 64). An enabled route names a destination of the workers."
        error={fieldError(err, 'name')}
      >
        <TextInput mono value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <div className={styles.grid}>
        <Field label="Channel">
          <Select
            value={channel}
            onChange={setChannel}
            options={ROUTE_CHANNELS.map((c) => ({ value: c, label: ROUTE_CHANNEL_LABEL[c] }))}
          />
        </Field>
        <Field label="Lowest severity sent">
          <Select value={min} onChange={setMin} options={SEVERITY_OPTIONS} />
        </Field>
      </div>
      <fieldset className={styles.row}>
        <legend className={styles.muted}>Notify on</legend>
        {NOTIFY_REASONS.map((r) => (
          <Checkbox
            key={r}
            label={NOTIFY_REASON_LABEL[r]}
            checked={notify.includes(r)}
            onChange={(e) =>
              setNotify(e.target.checked ? [...notify, r] : notify.filter((x) => x !== r))
            }
          />
        ))}
      </fieldset>
      <Field label="Only these rules" hint="Comma-separated rule ids; empty means every rule">
        <TextInput mono value={rules} onChange={(e) => setRules(e.target.value)} />
      </Field>
      <Field label="Never these rules" hint="Comma-separated rule ids">
        <TextInput mono value={exclude} onChange={(e) => setExclude(e.target.value)} />
      </Field>
      {spec?.integration && (
        <Field
          label="Integration"
          hint="Not used: the server refuses a route that sets it. Clear it to save."
          error={fieldError(err, 'integration')}
        >
          <TextInput mono value={integration} onChange={(e) => setIntegration(e.target.value)} />
        </Field>
      )}
      <RateLimitFields value={rate} onChange={setRate} error={(f) => fieldError(err, f)} />
      <DigestFields value={digest} onChange={setDigest} error={(f) => fieldError(err, f)} />
      <Checkbox label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
      {channel === 'email' && (
        <p className={styles.muted}>
          No component sends alerts by e-mail: the server refuses this.
        </p>
      )}
      {!enabled && (
        <p className={styles.muted}>
          Disabled: its destination gets nothing at all while the route is stored disabled.
        </p>
      )}
    </SpecDialog>
  );
}

function RoutesTab() {
  const columns = useMemo<ColumnDef<NotificationRouteView>[]>(
    () => [
      {
        id: 'name',
        header: 'Name',
        value: (r) => r.spec.name,
        cell: (r) => <span className="mono">{r.spec.name}</span>,
        width: 180,
        required: true,
      },
      {
        id: 'channel',
        header: 'Channel',
        value: (r) => ROUTE_CHANNEL_LABEL[r.spec.channel],
        width: 110,
      },
      {
        id: 'min_severity',
        header: 'From severity',
        value: (r) => SEVERITY_RANK[r.spec.min_severity],
        exportValue: (r) => r.spec.min_severity,
        cell: (r) => <SeverityBadge severity={r.spec.min_severity} />,
        width: 130,
      },
      {
        id: 'notify_on',
        header: 'Notify on',
        value: (r) => (r.spec.notify_on ?? []).map((n) => NOTIFY_REASON_LABEL[n]),
        width: 200,
        sortable: false,
      },
      {
        id: 'rules',
        header: 'Rules',
        value: (r) => (r.spec.rules?.length ? r.spec.rules : ['every rule']),
        width: 200,
        sortable: false,
      },
      {
        id: 'rate_limit',
        header: 'Rate limit',
        value: (r) => describeRate(r.spec.rate_limit),
        width: 220,
        sortable: false,
      },
      {
        id: 'digest',
        header: 'Digest',
        value: (r) => describeDigest(r.spec.digest),
        width: 200,
        sortable: false,
      },
      {
        id: 'enabled',
        header: 'State',
        value: (r) => (r.spec.enabled === false ? 'disabled' : 'enabled'),
        cell: (r) =>
          enabledBadge(r.spec.enabled, {
            refused: r.refused,
            running: r.enforced,
            silences: true,
          }),
        width: 230,
        sortable: false,
      },
      createdColumn<NotificationRouteView>(),
    ],
    [],
  );
  const state = useTabState('routes', columns);
  const list = useRoutes(state.query, state.sort);
  const fields = useListFields('listNotificationRoutes');
  const res = useRoute(state.editing || null);
  return (
    <>
      <TabList
        tab="routes"
        label="Notification routes"
        noun="route"
        list={list}
        columns={columns}
        state={state}
        fields={fields.fields}
        placeholder="e.g. channel:paging enabled:true"
        createOperation="createNotificationRoute"
        createLabel="New route"
      />
      {state.creating && <RouteDialog current={null} onClose={state.close} reload={null} />}
      {state.editing && (
        <Loader res={res} onClose={state.close}>
          {(view, etag, edit) => (
            <RouteDialog
              key={etag ?? view.meta.etag}
              current={{ view, id: view.id, etag: etag ?? view.meta.etag }}
              onClose={state.close}
              reload={edit.reload}
              notice={edit.notice}
            />
          )}
        </Loader>
      )}
    </>
  );
}

// --- Webhooks -----------------------------------------------------------------------------

/** A signing secret, shown once: it is kept by this dialog only and gone when it closes. */
function SecretDialog({ hook, onClose }: { hook: WebhookWithSecret; onClose: () => void }) {
  return (
    <Dialog
      open
      onClose={onClose}
      title="Signing secret"
      description="Shown once. Store it in the receiver now: it cannot be displayed again, only rotated."
      size="md"
      footer={
        <Button variant="primary" onClick={onClose}>
          Done
        </Button>
      }
    >
      <div className={styles.stack}>
        <p className={styles.muted}>
          Webhook <strong>{hook.name}</strong> signs each delivery with HMAC-SHA256 in the{' '}
          <span className="mono">RSH-Signature</span> header.
        </p>
        <p className={styles.secret} aria-label="Secret">
          {hook.secret}
        </p>
        <div>
          <CopyButton value={hook.secret} label="Copy secret" />
        </div>
      </div>
    </Dialog>
  );
}

function DeliveryDialog({ delivery, onClose }: { delivery: Delivery; onClose: () => void }) {
  return (
    <Dialog
      open
      onClose={onClose}
      title="Test delivery queued"
      description="The API queued this request to the receiver; its outcome is in the receiver's logs."
      size="lg"
      footer={
        <Button variant="primary" onClick={onClose}>
          Done
        </Button>
      }
    >
      <div className={styles.stack}>
        <dl className={styles.facts} aria-label="Delivery">
          <dt>Delivery</dt>
          <dd className="mono">{delivery.id}</dd>
          <dt>Event</dt>
          <dd>{WEBHOOK_EVENT_LABEL[delivery.event] ?? delivery.event}</dd>
          <dt>URL</dt>
          <dd className="mono">{delivery.url}</dd>
          {delivery.headers.map(([k, v], i) => (
            <FragmentPair key={`${k}-${i}`} k={k} v={v} />
          ))}
        </dl>
        <pre className={styles.code} tabIndex={0} role="region" aria-label="Delivery body">
          {delivery.body}
        </pre>
      </div>
    </Dialog>
  );
}

function FragmentPair({ k, v }: { k: string; v: string }) {
  return (
    <>
      <dt className="mono">{k}</dt>
      <dd className="mono">{v}</dd>
    </>
  );
}

function WebhookDialog({
  current,
  onClose,
  reload,
  notice,
  onSecret,
}: {
  notice?: string | null;
  current: Current<WebhookView> | null;
  onClose: () => void;
  reload: (() => unknown) | null;
  onSecret: (hook: WebhookWithSecret) => void;
}) {
  const m = useWebhookMutations();
  const secrets = useWebhookSecrets();
  const toast = useToast();
  const v = current?.view;
  const [name, setName] = useState(v?.name ?? '');
  const [url, setUrl] = useState(v?.url ?? 'https://');
  const [events, setEvents] = useState<WebhookEvent[]>(v?.events ?? ['alert.raised']);
  const [min, setMin] = useState<string>(v?.min_severity ?? '');
  const [enabled, setEnabled] = useState(v?.enabled !== false);
  const [confirm, setConfirm] = useState<'rotate' | 'test' | null>(null);
  const [delivery, setDelivery] = useState<Delivery | null>(null);
  const testRefused = useNotConfigured('testWebhook');
  const err = current ? m.replace.error : secrets.create.error;
  const spec = (): WebhookSpec => ({
    name: name.trim(),
    url: url.trim(),
    events,
    min_severity: isOneOf(SEVERITIES, min) ? min : null,
    enabled,
  });
  const save = async () => {
    try {
      if (current) {
        await m.replaceOne(current.id, spec(), current.etag);
        toast.show({ title: 'Webhook saved', tone: 'success' });
        onClose();
      } else {
        const res = await secrets.createOne(spec());
        onSecret(res.body);
      }
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) void reload?.();
    }
  };
  const rotate = async () => {
    if (!current) return;
    try {
      const res = await secrets.rotateOne(current.id, current.etag);
      setConfirm(null);
      onSecret(res.body);
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) void reload?.();
    }
  };
  const test = async () => {
    if (!current) return;
    try {
      const res = await m.sendTest(current.id);
      setConfirm(null);
      setDelivery(res.body.delivery);
    } catch {
      // Shown in the confirmation.
    }
  };
  if (delivery) return <DeliveryDialog delivery={delivery} onClose={() => setDelivery(null)} />;
  if (confirm === 'rotate' && current)
    return (
      <ConfirmDialog
        title="Rotate the signing secret?"
        description="The current secret stops working at once: deliveries fail verification until the receiver has the new one."
        confirmLabel="Rotate secret"
        busy={secrets.rotate.isPending}
        error={otherErrors(secrets.rotate.error, [])}
        onConfirm={() => void rotate()}
        onClose={() => setConfirm(null)}
      />
    );
  if (confirm === 'test' && current)
    return (
      <ConfirmDialog
        title="Send a test delivery?"
        description={
          <>
            A signed <span className="mono">ping</span> is sent to{' '}
            <span className="mono">{current.view.url}</span>, outside RSHoney.
          </>
        }
        confirmLabel="Send test"
        tone="primary"
        busy={m.test.isPending}
        error={testRefused ? null : otherErrors(m.test.error, [])}
        disabledReason={testRefused?.detail}
        onConfirm={() => void test()}
        onClose={() => setConfirm(null)}
      />
    );
  return (
    <SpecDialog
      notice={notice}
      title={current ? `Webhook ${current.view.name}` : 'New webhook'}
      description="Deliveries are signed with a secret shown once, at creation or rotation."
      editing={!!current}
      saving={m.replace.isPending || secrets.create.isPending}
      error={err}
      shown={['name', 'url', 'events']}
      canSave={name.trim() !== '' && events.length > 0}
      onSave={() => void save()}
      saveOperation={current ? 'replaceWebhook' : 'createWebhook'}
      deleteOperation="deleteWebhook"
      deleting={m.remove.isPending}
      deleteError={m.remove.error}
      deleteTitle="Delete this webhook?"
      onDelete={
        current
          ? () =>
              void attempt(
                () => m.deleteOne(current.id, current.etag),
                onClose,
                reload,
                toast,
                'Webhook deleted',
              )
          : undefined
      }
      onClose={onClose}
    >
      <Field label="Name" error={fieldError(err, 'name')}>
        <TextInput value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field
        label="Receiver URL"
        hint="https only, no credentials in the URL"
        error={fieldError(err, 'url')}
      >
        <TextInput mono value={url} onChange={(e) => setUrl(e.target.value)} />
      </Field>
      <fieldset className={styles.row}>
        <legend className={styles.muted}>Events</legend>
        {WEBHOOK_EVENTS.map((ev) => (
          <Checkbox
            key={ev}
            label={WEBHOOK_EVENT_LABEL[ev]}
            checked={events.includes(ev)}
            onChange={(e) =>
              setEvents(e.target.checked ? [...events, ev] : events.filter((x) => x !== ev))
            }
          />
        ))}
      </fieldset>
      {fieldError(err, 'events') && <p className={styles.errors}>{fieldError(err, 'events')}</p>}
      <Field label="Lowest alert severity (optional)">
        <Select
          value={min}
          onChange={setMin}
          options={[{ value: '', label: 'Any' }, ...SEVERITY_OPTIONS]}
        />
      </Field>
      <Checkbox label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
      {current && (
        <div className={styles.row}>
          <GatedButton
            operation="rotateWebhookSecret"
            size="sm"
            icon={<KeyRound size={14} aria-hidden="true" />}
            onClick={() => setConfirm('rotate')}
          >
            Rotate secret
          </GatedButton>
          <GatedButton
            operation="testWebhook"
            size="sm"
            icon={<Send size={14} aria-hidden="true" />}
            onClick={() => setConfirm('test')}
          >
            Send test
          </GatedButton>
        </div>
      )}
    </SpecDialog>
  );
}

function WebhooksTab() {
  const access = useOperationAccess('listWebhooks');
  const columns = useMemo<ColumnDef<WebhookView>[]>(
    () => [
      { id: 'name', header: 'Name', value: (w) => w.name, width: 220, required: true },
      {
        id: 'url',
        header: 'Receiver',
        value: (w) => w.url,
        cell: (w) => <span className="mono">{w.url}</span>,
        width: 280,
        sortable: false,
      },
      { id: 'event', header: 'Events', value: (w) => w.events, width: 220, sortable: false },
      {
        id: 'min_severity',
        header: 'From severity',
        value: (w) => (w.min_severity ? SEVERITY_RANK[w.min_severity] : -1),
        exportValue: (w) => w.min_severity ?? null,
        cell: (w) => (w.min_severity ? <SeverityBadge severity={w.min_severity} /> : 'Any'),
        width: 130,
        sortable: false,
      },
      {
        id: 'enabled',
        header: 'State',
        value: (w) => (w.enabled ? 'enabled' : 'disabled'),
        cell: (w) => enabledBadge(w.enabled),
        width: 100,
        sortable: false,
      },
      {
        id: 'created_at',
        header: 'Created (UTC)',
        value: (w) => w.created_at,
        cell: (w) => <span className="num">{formatTimestamp(w.created_at)}</span>,
        width: 168,
        sortDescFirst: true,
      },
    ],
    [],
  );
  const state = useTabState('webhooks', columns);
  const list = useWebhooks(state.query, state.sort, access.allowed);
  const fields = useListFields('listWebhooks');
  const res = useWebhook(access.allowed ? state.editing || null : null);
  const [secret, setSecret] = useState<WebhookWithSecret | null>(null);
  if (!access.allowed)
    return (
      <EmptyState
        title="Webhooks are managed by administrators"
        description={`${access.reason}. Ask an administrator to add or change a receiver.`}
      />
    );
  const showSecret = (hook: WebhookWithSecret) => {
    state.close();
    setSecret(hook);
  };
  return (
    <>
      <TabList
        tab="webhooks"
        label="Webhooks"
        noun="webhook"
        list={list}
        columns={columns}
        state={state}
        fields={fields.fields}
        placeholder="e.g. event:alert.raised enabled:true"
        createOperation="createWebhook"
        createLabel="New webhook"
      />
      {state.creating && (
        <WebhookDialog current={null} onClose={state.close} reload={null} onSecret={showSecret} />
      )}
      {state.editing && (
        <Loader res={res} onClose={state.close}>
          {(view, etag, edit) => (
            <WebhookDialog
              key={etag ?? view.etag}
              current={{ view, id: view.id, etag: etag ?? view.etag }}
              onClose={state.close}
              reload={edit.reload}
              notice={edit.notice}
              onSecret={showSecret}
            />
          )}
        </Loader>
      )}
      {secret && <SecretDialog hook={secret} onClose={() => setSecret(null)} />}
    </>
  );
}

// --- Suppressions -------------------------------------------------------------------------

function daysUntil(iso: string | null | undefined, now: number): string {
  if (!iso) return '30';
  const d = Math.round((Date.parse(iso) - now) / DAY);
  return String(Math.min(90, Math.max(1, Number.isFinite(d) ? d : 30)));
}

function SuppressionDialog({
  current,
  onClose,
  reload,
  notice,
}: {
  notice?: string | null;
  current: Current<SuppressionView> | null;
  onClose: () => void;
  reload: (() => unknown) | null;
}) {
  const clock = useClock();
  const m = useSuppressionMutations();
  const toast = useToast();
  const refused = useConfigRefusal();
  const spec = current?.view.spec;
  const fields = useListFields('listAlerts');
  const [name, setName] = useState(spec?.name ?? '');
  const [kind, setKind] = useState<SuppressionKind>(spec?.kind ?? 'suppress');
  const [filter, setFilter] = useState(spec?.filter ?? '');
  const [reason, setReason] = useState(spec?.reason ?? '');
  const [days, setDays] = useState(() => daysUntil(spec?.expires_at, clock()));
  const [enabled, setEnabled] = useState(spec?.enabled !== false);
  const n = Number.parseInt(days, 10);
  const daysOk = Number.isInteger(n) && n >= 1 && n <= 90;
  const err = current ? m.replace.error : m.create.error;
  const save = () => {
    const body: Suppression = {
      name,
      kind,
      filter,
      reason,
      expires_at: new Date(clock() + n * DAY).toISOString(),
      enabled,
    };
    void attempt(
      () => m.save(body, current ? { id: current.id, etag: current.etag } : null),
      onClose,
      reload,
      toast,
      current ? 'Suppression saved' : 'Suppression created',
      refused,
    );
  };
  return (
    <SpecDialog
      notice={notice}
      title={current ? `Suppression ${current.view.spec.name}` : 'New suppression'}
      description="Matching alerts are still raised and searchable. Suppress hides them from the queue and from notifications; mute only stops the notifications. Every suppression expires."
      editing={!!current}
      saving={m.create.isPending || m.replace.isPending}
      error={err}
      shown={['name', 'filter', 'reason', 'expires_at']}
      canSave={daysOk && name.trim() !== '' && filter.trim() !== '' && reason.trim() !== ''}
      onSave={save}
      saveOperation={current ? 'replaceSuppression' : 'createSuppression'}
      deleteOperation="deleteSuppression"
      deleting={m.remove.isPending}
      deleteError={m.remove.error}
      deleteTitle="Delete this suppression?"
      onDelete={
        current
          ? () =>
              void attempt(
                () => m.deleteOne(current.id, current.etag),
                onClose,
                reload,
                toast,
                'Suppression deleted',
                refused,
              )
          : undefined
      }
      onClose={onClose}
    >
      <Field label="Name" error={fieldError(err, 'name')}>
        <TextInput value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field label="Kind">
        <Select
          value={kind}
          onChange={setKind}
          options={SUPPRESSION_KINDS.map((k) => ({ value: k, label: SUPPRESSION_KIND_LABEL[k] }))}
        />
      </Field>
      <Field
        label="Alert filter"
        hint={`An alert query, e.g. rule:commodity-scanning; fields: ${fields.fields.map((f) => f.name).join(', ')}`}
        error={fieldError(err, 'filter')}
      >
        <TextInput mono value={filter} onChange={(e) => setFilter(e.target.value)} />
      </Field>
      <Field label="Reason" error={fieldError(err, 'reason')}>
        <Textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={2} />
      </Field>
      <Field
        label="Expires in (days)"
        hint="1 to 90 days"
        error={daysOk ? fieldError(err, 'expires_at') : 'Between 1 and 90 days'}
      >
        <TextInput
          type="number"
          min={1}
          max={90}
          value={days}
          onChange={(e) => setDays(e.target.value)}
        />
      </Field>
      <Checkbox label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
    </SpecDialog>
  );
}

function SuppressionsTab() {
  const now = useNowTicking();
  const columns = useMemo<ColumnDef<SuppressionView>[]>(
    () => [
      { id: 'name', header: 'Name', value: (s) => s.spec.name, width: 220, required: true },
      {
        id: 'kind',
        header: 'Kind',
        value: (s) => SUPPRESSION_KIND_LABEL[s.spec.kind],
        width: 120,
        sortable: false,
      },
      {
        id: 'filter',
        header: 'Filter',
        value: (s) => s.spec.filter,
        cell: (s) => <span className="mono">{s.spec.filter}</span>,
        width: 260,
        sortable: false,
      },
      {
        id: 'expires_at',
        header: 'Expires (UTC)',
        value: (s) => s.spec.expires_at,
        cell: (s) => (
          <span className={styles.row}>
            <span className="num">{formatTimestamp(s.spec.expires_at)}</span>
            {Date.parse(s.spec.expires_at) <= now && <Badge tone="neutral">Expired</Badge>}
          </span>
        ),
        width: 200,
      },
      {
        id: 'enabled',
        header: 'State',
        value: (s) => (s.spec.enabled === false ? 'disabled' : 'enabled'),
        cell: (s) =>
          enabledBadge(s.spec.enabled, {
            refused: s.refused,
            running: s.enforced,
            expired: Date.parse(s.spec.expires_at) <= now,
          }),
        width: 100,
        sortable: false,
      },
      createdColumn<SuppressionView>(),
    ],
    [now],
  );
  const state = useTabState('suppressions', columns);
  const list = useSuppressions(state.query, state.sort);
  const fields = useListFields('listSuppressions');
  const res = useSuppression(state.editing || null);
  return (
    <>
      <TabList
        tab="suppressions"
        label="Suppressions"
        noun="suppression"
        list={list}
        columns={columns}
        state={state}
        fields={fields.fields}
        placeholder="e.g. kind:mute"
        createOperation="createSuppression"
        createLabel="New suppression"
      />
      {state.creating && <SuppressionDialog current={null} onClose={state.close} reload={null} />}
      {state.editing && (
        <Loader res={res} onClose={state.close}>
          {(view, etag, edit) => (
            <SuppressionDialog
              key={etag ?? view.meta.etag}
              current={{ view, id: view.id, etag: etag ?? view.meta.etag }}
              onClose={state.close}
              reload={edit.reload}
              notice={edit.notice}
            />
          )}
        </Loader>
      )}
    </>
  );
}

// --- Known scanners -----------------------------------------------------------------------

function ScannerDialog({
  current,
  onClose,
  reload,
  notice,
}: {
  notice?: string | null;
  current: Current<KnownScannerView> | null;
  onClose: () => void;
  reload: (() => unknown) | null;
}) {
  const m = useScannerMutations();
  const toast = useToast();
  const refused = useConfigRefusal();
  const spec = current?.view.spec;
  const [name, setName] = useState(spec?.name ?? '');
  const [networks, setNetworks] = useState((spec?.networks ?? []).join('\n'));
  const [reason, setReason] = useState(spec?.reason ?? '');
  const [reference, setReference] = useState(spec?.reference ?? '');
  const [expires, setExpires] = useState(toLocalInput(spec?.expires_at));
  const err = current ? m.replace.error : m.create.error;
  const save = () => {
    const body: KnownScanner = {
      name,
      networks: splitList(networks),
      reason,
      reference: reference.trim() || null,
      expires_at: fromLocalInput(expires),
    };
    void attempt(
      () => m.save(body, current ? { id: current.id, etag: current.etag } : null),
      onClose,
      reload,
      toast,
      current ? 'Scanner saved' : 'Scanner declared',
      refused,
    );
  };
  return (
    <SpecDialog
      notice={notice}
      title={current ? `Scanner ${current.view.spec.name}` : 'Declare a known scanner'}
      description="Activity from these networks is classed as research scanning: it stays searchable but does not raise internal-decoy alerts."
      editing={!!current}
      saving={m.create.isPending || m.replace.isPending}
      error={err}
      shown={['name', 'networks', 'reason', 'url', 'reference', 'expires_at']}
      canSave={name.trim() !== '' && splitList(networks).length > 0 && reason.trim() !== ''}
      onSave={save}
      saveOperation={current ? 'replaceKnownScanner' : 'addKnownScanner'}
      deleteOperation="deleteKnownScanner"
      deleting={m.remove.isPending}
      deleteError={m.remove.error}
      deleteTitle="Delete this known scanner?"
      onDelete={
        current
          ? () =>
              void attempt(
                () => m.deleteOne(current.id, current.etag),
                onClose,
                reload,
                toast,
                'Scanner deleted',
                refused,
              )
          : undefined
      }
      onClose={onClose}
    >
      <Field label="Organisation" error={fieldError(err, 'name')}>
        <TextInput value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field
        label="Networks"
        hint="One address or CIDR per line; IPv4 at least /16, IPv6 at least /32"
        error={fieldError(err, 'networks')}
      >
        <Textarea
          className="mono"
          value={networks}
          onChange={(e) => setNetworks(e.target.value)}
          rows={3}
        />
      </Field>
      <Field label="Reason" error={fieldError(err, 'reason')}>
        <Textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={2} />
      </Field>
      <Field
        label="Reference (optional)"
        hint="https URL of the published ranges"
        error={fieldError(err, 'url') ?? fieldError(err, 'reference')}
      >
        <TextInput mono value={reference} onChange={(e) => setReference(e.target.value)} />
      </Field>
      <Field label="Expires (UTC, optional)" error={fieldError(err, 'expires_at')}>
        <TextInput
          type="datetime-local"
          value={expires}
          onChange={(e) => setExpires(e.target.value)}
        />
      </Field>
    </SpecDialog>
  );
}

function ScannersTab() {
  const now = useNowTicking();
  const columns = useMemo<ColumnDef<KnownScannerView>[]>(
    () => [
      { id: 'name', header: 'Organisation', value: (s) => s.spec.name, width: 240, required: true },
      {
        id: 'network',
        header: 'Networks',
        value: (s) => s.spec.networks,
        cell: (s) => <span className="mono">{s.spec.networks.join(', ')}</span>,
        width: 260,
        sortable: false,
      },
      {
        id: 'reference',
        header: 'Reference',
        value: (s) => s.spec.reference ?? null,
        cell: (s) => (s.spec.reference ? <span className="mono">{s.spec.reference}</span> : '—'),
        width: 220,
        sortable: false,
      },
      {
        id: 'expires_at',
        header: 'Expires (UTC)',
        value: (s) => s.spec.expires_at ?? null,
        cell: (s) =>
          s.spec.expires_at ? (
            <span className="num">{formatTimestamp(s.spec.expires_at)}</span>
          ) : (
            'Never'
          ),
        width: 168,
      },
      {
        id: 'enforced',
        header: 'State',
        value: (s) => (s.enforced ? 'in force' : 'not in force'),
        cell: (s) => (
          <InForceBadge
            enforced={s.enforced}
            expired={!!s.spec.expires_at && Date.parse(s.spec.expires_at) <= now}
          />
        ),
        width: 120,
        sortable: false,
      },
      createdColumn<KnownScannerView>(),
    ],
    [now],
  );
  const state = useTabState('scanners', columns);
  const list = useScanners(state.query, state.sort);
  const fields = useListFields('listKnownScanners');
  const res = useScanner(state.editing || null);
  return (
    <>
      <TabList
        tab="scanners"
        label="Known scanners"
        noun="scanner"
        list={list}
        columns={columns}
        state={state}
        fields={fields.fields}
        placeholder="e.g. network:198.51.100.7"
        createOperation="addKnownScanner"
        createLabel="Declare scanner"
      />
      {state.creating && <ScannerDialog current={null} onClose={state.close} reload={null} />}
      {state.editing && (
        <Loader res={res} onClose={state.close}>
          {(view, etag, edit) => (
            <ScannerDialog
              key={etag ?? view.meta.etag}
              current={{ view, id: view.id, etag: etag ?? view.meta.etag }}
              onClose={state.close}
              reload={edit.reload}
              notice={edit.notice}
            />
          )}
        </Loader>
      )}
    </>
  );
}

// --- Maintenance windows ------------------------------------------------------------------

function WindowDialog({
  current,
  onClose,
  reload,
  notice,
}: {
  notice?: string | null;
  current: Current<MaintenanceWindowView> | null;
  onClose: () => void;
  reload: (() => unknown) | null;
}) {
  const clock = useClock();
  const m = useWindowMutations();
  const toast = useToast();
  const refused = useConfigRefusal();
  const spec = current?.view.spec;
  const [start, setStart] = useState(() =>
    toLocalInput(spec?.start ?? new Date(clock() + DAY).toISOString()),
  );
  const [end, setEnd] = useState(() =>
    toLocalInput(spec?.end ?? new Date(clock() + DAY + 2 * 3_600_000).toISOString()),
  );
  const [decoys, setDecoys] = useState((spec?.decoys ?? []).join(', '));
  const [sensors, setSensors] = useState((spec?.sensors ?? []).join(', '));
  const [groups, setGroups] = useState((spec?.sensor_groups ?? []).join(', '));
  const [repeat, setRepeat] = useState(spec?.repeat_every ?? '');
  const [until, setUntil] = useState(toLocalInput(spec?.until));
  const [reason, setReason] = useState(spec?.reason ?? '');
  const [maxSeverity, setMaxSeverity] = useState<Severity | ''>(spec?.max_severity ?? '');
  const [calendar, setCalendar] = useState(() => calendarDraft(spec?.calendar));
  const err = current ? m.replace.error : m.create.error;
  const s = fromLocalInput(start);
  const e = fromLocalInput(end);
  const cal = calendarBody(calendar);
  const save = () => {
    if (!s || !e || cal === undefined) return;
    const body: MaintenanceWindow = {
      start: s,
      end: e,
      decoys: splitList(decoys),
      sensors: splitList(sensors),
      sensor_groups: splitList(groups),
      // With a calendar, the contract wants no repeat_every / until.
      repeat_every: cal ? null : repeat.trim() || null,
      until: cal ? null : fromLocalInput(until),
      max_severity: maxSeverity === '' ? null : maxSeverity,
      calendar: cal,
      reason,
    };
    void attempt(
      () => m.save(body, current ? { id: current.id, etag: current.etag } : null),
      onClose,
      reload,
      toast,
      current ? 'Window saved' : 'Window created',
      refused,
    );
  };
  return (
    <SpecDialog
      notice={notice}
      title={current ? 'Maintenance window' : 'New maintenance window'}
      description="Alerts on these decoys or sensors are held during the window (planned changes, persona rotation)."
      editing={!!current}
      saving={m.create.isPending || m.replace.isPending}
      error={err}
      shown={[
        'start',
        'end',
        'decoys',
        'repeat_every',
        'until',
        'reason',
        'max_severity',
        'calendar',
      ]}
      canSave={!!s && !!e && reason.trim() !== '' && cal !== undefined}
      onSave={save}
      saveOperation={current ? 'replaceMaintenanceWindow' : 'createMaintenanceWindow'}
      deleteOperation="deleteMaintenanceWindow"
      deleting={m.remove.isPending}
      deleteError={m.remove.error}
      deleteTitle="Delete this maintenance window?"
      onDelete={
        current
          ? () =>
              void attempt(
                () => m.deleteOne(current.id, current.etag),
                onClose,
                reload,
                toast,
                'Window deleted',
                refused,
              )
          : undefined
      }
      onClose={onClose}
    >
      <div className={styles.grid}>
        <Field label="Start (UTC)" error={fieldError(err, 'start')}>
          <TextInput
            type="datetime-local"
            value={start}
            onChange={(ev) => setStart(ev.target.value)}
          />
        </Field>
        <Field
          label="End (UTC)"
          hint={
            calendar.on
              ? 'Occurrences start before it (at most 366 days after the start)'
              : 'At most 7 days after the start'
          }
          error={fieldError(err, 'end')}
        >
          <TextInput type="datetime-local" value={end} onChange={(ev) => setEnd(ev.target.value)} />
        </Field>
      </div>
      <Field label="Decoys" hint="Comma-separated decoy ids" error={fieldError(err, 'decoys')}>
        <TextInput mono value={decoys} onChange={(ev) => setDecoys(ev.target.value)} />
      </Field>
      <div className={styles.grid}>
        <Field label="Sensors" hint="Comma-separated">
          <TextInput mono value={sensors} onChange={(ev) => setSensors(ev.target.value)} />
        </Field>
        <Field label="Sensor groups" hint="Comma-separated">
          <TextInput mono value={groups} onChange={(ev) => setGroups(ev.target.value)} />
        </Field>
      </div>
      <Field
        label="Hold back up to"
        hint="The most severe alert held during the window; more severe ones still go"
        error={fieldError(err, 'max_severity')}
      >
        <Select<Severity | ''>
          value={maxSeverity}
          onChange={setMaxSeverity}
          options={MAX_SEVERITY_CHOICES}
        />
      </Field>
      <CalendarFields value={calendar} onChange={setCalendar} error={(f) => fieldError(err, f)} />
      {!calendar.on && (
        <div className={styles.grid}>
          <Field
            label="Repeat every (optional)"
            hint="e.g. 7d"
            error={fieldError(err, 'repeat_every')}
          >
            <TextInput mono value={repeat} onChange={(ev) => setRepeat(ev.target.value)} />
          </Field>
          <Field
            label="Until (UTC)"
            hint="Required with a repeat; at most 366 days"
            error={fieldError(err, 'until')}
          >
            <TextInput
              type="datetime-local"
              value={until}
              onChange={(ev) => setUntil(ev.target.value)}
            />
          </Field>
        </div>
      )}
      <Field label="Reason" error={fieldError(err, 'reason')}>
        <Textarea value={reason} onChange={(ev) => setReason(ev.target.value)} rows={2} />
      </Field>
    </SpecDialog>
  );
}

function WindowsTab() {
  const now = useNowTicking();
  const columns = useMemo<ColumnDef<MaintenanceWindowView>[]>(
    () => [
      {
        id: 'start',
        header: 'Start (UTC)',
        value: (w) => w.spec.start,
        cell: (w) => <span className="num">{formatTimestamp(w.spec.start)}</span>,
        width: 168,
        required: true,
        sortDescFirst: true,
      },
      {
        id: 'end',
        header: 'End (UTC)',
        value: (w) => w.spec.end,
        cell: (w) => <span className="num">{formatTimestamp(w.spec.end)}</span>,
        width: 168,
      },
      {
        id: 'decoy',
        header: 'Decoys',
        value: (w) => w.spec.decoys ?? [],
        cell: (w) => (
          <span className={styles.row}>
            {(w.spec.decoys ?? []).map((d) => (
              <EntityLink key={d} kind="decoy" id={d} plain />
            ))}
          </span>
        ),
        width: 220,
        sortable: false,
      },
      {
        id: 'repeat',
        header: 'Repeats',
        value: (w) =>
          w.spec.calendar
            ? describeCalendar(w.spec.calendar)
            : w.spec.repeat_every
              ? `every ${w.spec.repeat_every}`
              : 'once',
        width: 220,
        sortable: false,
      },
      {
        id: 'max_severity',
        header: 'Held back',
        value: (w) => describeMaxSeverity(w.spec.max_severity),
        width: 140,
        sortable: false,
      },
      { id: 'reason', header: 'Reason', value: (w) => w.spec.reason, width: 260, sortable: false },
      {
        id: 'enforced',
        header: 'State',
        value: (w) => (w.enforced ? 'in force' : 'not in force'),
        cell: (w) => {
          const last = w.spec.repeat_every ? w.spec.until : w.spec.end;
          return <InForceBadge enforced={w.enforced} expired={!!last && Date.parse(last) <= now} />;
        },
        width: 120,
        sortable: false,
      },
      createdColumn<MaintenanceWindowView>(),
    ],
    [now],
  );
  const state = useTabState('windows', columns, { id: 'start', desc: true });
  const list = useWindows(state.query, state.sort);
  const fields = useListFields('listMaintenanceWindows');
  const res = useWindow(state.editing || null);
  return (
    <>
      <TabList
        tab="windows"
        label="Maintenance windows"
        noun="window"
        list={list}
        columns={columns}
        state={state}
        fields={fields.fields}
        placeholder="e.g. start:>2026-12-01"
        createOperation="createMaintenanceWindow"
        createLabel="New window"
      />
      {state.creating && <WindowDialog current={null} onClose={state.close} reload={null} />}
      {state.editing && (
        <Loader res={res} onClose={state.close}>
          {(view, etag, edit) => (
            <WindowDialog
              key={etag ?? view.meta.etag}
              current={{ view, id: view.id, etag: etag ?? view.meta.etag }}
              onClose={state.close}
              reload={edit.reload}
              notice={edit.notice}
            />
          )}
        </Loader>
      )}
    </>
  );
}

// --- Page ---------------------------------------------------------------------------------

/**
 * Where alerts go and what is held back (docs/05 §2.12): notification routes, webhooks,
 * suppressions, known scanners and maintenance windows, one tab each (`?tab=`).
 */
export function RoutingPage() {
  const location = useLocation();
  const [tab] = useSearchParamState('tab', 'routes');
  const setParams = useSetSearchParams();
  const current = TABS.find((t) => t.id === tab)?.id ?? 'routes';
  return (
    <Page>
      <PageHeader
        title="Routing"
        description="Where alerts are sent, and what is held back: suppressions, declared scanners, maintenance windows."
        breadcrumbs={[
          { label: 'Alerts', to: withGlobalParams(paths.alerting, location.search) },
          { label: 'Routing' },
        ]}
      />
      <AlertingNav />
      <Tabs
        label="Routing sections"
        idPrefix="routing"
        tabs={TABS}
        value={current}
        onChange={(id) => setParams({ tab: id, q: null, edit: null, new: null }, false)}
      />
      <TabPanel idPrefix="routing" tabId={current}>
        {current === 'routes' && <RoutesTab />}
        {current === 'webhooks' && <WebhooksTab />}
        {current === 'suppressions' && <SuppressionsTab />}
        {current === 'scanners' && <ScannersTab />}
        {current === 'windows' && <WindowsTab />}
      </TabPanel>
    </Page>
  );
}
