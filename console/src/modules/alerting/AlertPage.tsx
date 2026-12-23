import { BellOff, Check, FolderPlus, Link2, UserPlus } from 'lucide-react';
import { useState } from 'react';
import { Link, useLocation, useParams } from 'react-router';
import { isApiError, mayHaveBeenDone, useApiQuery } from '@/api';
import type { AlertSessionCoverage, AlertView, CloseReason } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { useAuth } from '@/auth';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  CUT_ALERT_RULE,
  cx,
  Dialog,
  ErrorState,
  Field,
  Page,
  PageHeader,
  Select,
  SessionCoverageNote,
  SeverityBadge,
  SkeletonText,
  Textarea,
  TextInput,
  useToast,
  failureTitle,
} from '@/components';
import { SEVERITY_LABEL } from '@/domain/vocab';
import { EntityLink } from '@/investigation';
import { formatInt, formatTimestamp } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import styles from './alerting.module.css';
import { STATUS_TONE } from './AlertsPage';
import { useAlert, useAlertActions, useDecoy, useExposure, useSessionDetail } from './data';
import { AlertingNav, fieldError, otherErrors } from './ui';
import { ALERT_STATUS_LABEL, CLOSE_REASONS, CLOSE_REASON_LABEL, SEVERITY_MEANING } from './vocab';
import { GatedButton } from '@/components/access';

/** Vulnerabilities whose exposure is shown (one call each). */
const MAX_EXPOSURE_VULNS = 3;

/** Our exposure to one vulnerability (W1), honest about what the sources could not tell. */
function ExposureLine({ vuln }: { vuln: string }) {
  const location = useLocation();
  const q = useExposure(vuln);
  const link = (
    <Link to={withGlobalParams(paths.exploit(vuln), location.search)} className="mono">
      {vuln}
    </Link>
  );
  if (q.isPending) return <li>{link}: reading our exposure…</li>;
  if (q.isError)
    return (
      <li>
        {link}: exposure unavailable ({q.error.message}).
      </li>
    );
  const r = q.data;
  const missing = r.sources.filter((s) => !s.available).map((s) => s.source);
  return (
    <li>
      {link}:{' '}
      {r.summary.affected > 0 ? (
        <strong>
          {formatInt(r.summary.affected)} of our assets run an affected version
          {r.summary.internet_facing > 0
            ? `, ${formatInt(r.summary.internet_facing)} facing the Internet`
            : ''}
        </strong>
      ) : (
        'none of our known assets runs an affected version'
      )}
      {r.summary.scanner_confirmed > 0
        ? `; ${formatInt(r.summary.scanner_confirmed)} confirmed by a scanner`
        : ''}
      {r.summary.version_unknown > 0
        ? `; ${formatInt(r.summary.version_unknown)} with an unknown version`
        : ''}
      .{r.affected_unknown ? ' The affected versions are not known.' : ''}
      {missing.length ? ` Sources unavailable: ${missing.join(', ')}.` : ''}
      {r.truncated ? ' The asset list was truncated.' : ''}
    </li>
  );
}

/**
 * W1: an alert on a vulnerability is correlated with our own exposure (the exploits module's
 * exposure report), from the vulnerabilities of the alert's first session.
 */
function ExposureCallout({ sessionId }: { sessionId: string }) {
  const session = useSessionDetail(sessionId);
  const vulns = (session.data?.vulns ?? []).slice(0, MAX_EXPOSURE_VULNS);
  if (!vulns.length) return null;
  return (
    <section className={cx(styles.callout, styles.warning)} aria-label="Exposure">
      <strong>Do we run what was attacked?</strong>
      <ul className={styles.list}>
        {vulns.map((v) => (
          <ExposureLine key={v} vuln={v} />
        ))}
      </ul>
    </section>
  );
}

/** W3: an internal decoy has no legitimate traffic; touching it is critical. */
function InternalDecoyCallout({ decoyId }: { decoyId: string }) {
  const location = useLocation();
  const decoy = useDecoy(decoyId);
  if (decoy.data?.spec.exposure !== 'internal') return null;
  return (
    <section className={cx(styles.callout, styles.danger)} aria-label="Internal decoy">
      <strong>Internal decoy touched</strong>
      <span>
        Nothing legitimate talks to <EntityLink kind="decoy" id={decoyId} />: activity there means
        someone is already inside, unless the source is a{' '}
        <Link to={withGlobalParams(paths.alertRouting('scanners'), location.search)}>
          declared scanner
        </Link>
        .
      </span>
    </section>
  );
}

function AssignDialog({
  alert,
  onClose,
  onStale,
}: {
  alert: AlertView;
  onClose: () => void;
  onStale: () => void;
}) {
  const { identity } = useAuth();
  const actions = useAlertActions();
  const toast = useToast();
  const [value, setValue] = useState(alert.assignee ?? '');
  const me = identity?.kind === 'user' || identity?.id.startsWith('user:') ? identity.id : null;
  const submit = async () => {
    try {
      await actions.assignTo(alert, value.trim() === '' ? null : value.trim());
      toast.show({ title: value.trim() ? 'Alert assigned' : 'Alert unassigned', tone: 'success' });
      onClose();
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) onStale();
    }
  };
  const err = actions.assign.error;
  return (
    <Dialog
      open
      onClose={onClose}
      title="Assign this alert"
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={actions.assign.isPending}
            onClick={() => void submit()}
          >
            Assign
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
        <Field
          label="Assignee"
          hint="A principal such as user:jdoe; leave empty to unassign"
          error={fieldError(err, 'assignee')}
        >
          <TextInput mono value={value} onChange={(e) => setValue(e.target.value)} />
        </Field>
        {me && (
          <div>
            <Button size="sm" variant="ghost" onClick={() => setValue(me)}>
              Assign to me
            </Button>
          </div>
        )}
        {otherErrors(err, ['assignee']) && (
          <p role="alert" className={styles.errors}>
            {otherErrors(err, ['assignee'])}
          </p>
        )}
      </form>
    </Dialog>
  );
}

function LinkCaseDialog({
  alert,
  onClose,
  onStale,
  onUnsure,
  onLinked,
}: {
  alert: AlertView;
  onClose: () => void;
  onStale: () => void;
  /** The link may have been stored although the answer was a failure: read the alert again. */
  onUnsure: () => void;
  onLinked: (coverage: AlertSessionCoverage | null) => void;
}) {
  const actions = useAlertActions();
  const toast = useToast();
  const cases = useApiQuery('listCases', { query: { limit: 50 } });
  const [value, setValue] = useState(alert.case_id ?? '');
  const open = (cases.data?.items ?? []).filter((c) => c.status !== 'closed');
  const submit = async () => {
    if (!value.trim()) return;
    onLinked(null);
    try {
      const r = await actions.linkCase(alert, value.trim());
      onLinked(r.body.evidence_sessions ?? null);
      toast.show({ title: 'Alert linked to the case', tone: 'success' });
      onClose();
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) onStale();
      else if (mayHaveBeenDone(err)) onUnsure();
    }
  };
  const err = actions.link.error;
  return (
    <Dialog
      open
      onClose={onClose}
      title="Link this alert to a case"
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={actions.link.isPending}
            disabled={!value.trim()}
            onClick={() => void submit()}
          >
            Link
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
        {open.length > 0 && (
          <Field label="Open case">
            <Select
              value={open.some((c) => c.id === value) ? value : ''}
              onChange={setValue}
              options={[
                { value: '', label: 'Choose a case…' },
                ...open.map((c) => ({ value: c.id, label: c.title })),
              ]}
            />
          </Field>
        )}
        <Field label="Case identifier" hint="cas_…" error={fieldError(err, 'case_id')}>
          <TextInput mono value={value} onChange={(e) => setValue(e.target.value)} />
        </Field>
        {otherErrors(err, ['case_id']) && (
          <p role="alert" className={styles.errors}>
            {otherErrors(err, ['case_id'])}
          </p>
        )}
      </form>
    </Dialog>
  );
}

function CloseDialog({
  alert,
  onClose,
  onStale,
}: {
  alert: AlertView;
  onClose: () => void;
  onStale: () => void;
}) {
  const actions = useAlertActions();
  const toast = useToast();
  const [reason, setReason] = useState<CloseReason>('true_positive');
  const [comment, setComment] = useState('');
  const submit = async () => {
    try {
      await actions.closeAlert(alert, {
        reason,
        comment: comment.trim() === '' ? null : comment,
      });
      toast.show({ title: 'Alert closed', tone: 'success' });
      onClose();
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) onStale();
    }
  };
  const err = actions.close.error;
  return (
    <ConfirmDialog
      title="Close this alert?"
      description="A closed alert cannot be reopened; a new occurrence raises a new alert."
      confirmLabel="Close alert"
      busy={actions.close.isPending}
      error={otherErrors(err, ['comment'])}
      onConfirm={() => void submit()}
      onClose={onClose}
    >
      <div className={styles.form}>
        <Field label="Close reason">
          <Select
            value={reason}
            onChange={setReason}
            options={CLOSE_REASONS.map((r) => ({ value: r, label: CLOSE_REASON_LABEL[r] }))}
          />
        </Field>
        <Field
          label="Comment (optional)"
          hint="At most 2000 characters"
          error={fieldError(err, 'comment')}
        >
          <Textarea
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            rows={3}
            maxLength={2000}
          />
        </Field>
      </div>
    </ConfirmDialog>
  );
}

type Dialogs = 'assign' | 'case' | 'close' | null;

/**
 * One alert: what it means (§6), why it matters to us (W1 exposure, W3 internal decoy), its
 * evidence, and the triage actions (acknowledge, assign, link to a case, close).
 */
export function AlertPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const toast = useToast();
  const res = useAlert(id);
  const actions = useAlertActions();
  const [dialog, setDialog] = useState<Dialogs>(null);
  const [stale, setStale] = useState(false);
  const [coverage, setCoverage] = useState<AlertSessionCoverage | null>(null);
  const back = withGlobalParams(paths.alerting, location.search);

  if (res.isPending)
    return (
      <Page>
        <PageHeader title="Alert" breadcrumbs={[{ label: 'Alerts', to: back }]} />
        <SkeletonText lines={6} />
      </Page>
    );
  if (res.isError)
    return (
      <Page>
        <PageHeader title="Alert" breadcrumbs={[{ label: 'Alerts', to: back }]} />
        <ErrorState error={res.error} onRetry={() => void res.refetch()} />
      </Page>
    );
  const a: AlertView = { ...res.data.body, etag: res.data.etag ?? res.data.body.etag };
  const onStale = () => {
    setStale(true);
    void res.refetch();
  };
  const firstSession = a.sessions?.[0] ?? null;
  const acknowledge = async () => {
    try {
      await actions.acknowledge(a);
      setStale(false);
      toast.show({ title: 'Alert acknowledged', tone: 'success' });
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) onStale();
      else
        toast.show({
          title: failureTitle(err, 'Not acknowledged', 'Acknowledgement: outcome unknown'),
          description: otherErrors(err, []) ?? undefined,
          tone: 'danger',
        });
    }
  };
  const closed = a.status === 'closed';

  return (
    <Page>
      <PageHeader
        title={a.title}
        breadcrumbs={[{ label: 'Alerts', to: back }, { label: a.id }]}
        meta={
          <span className={styles.row}>
            <SeverityBadge severity={a.severity} />
            <Badge tone={STATUS_TONE[a.status]}>{ALERT_STATUS_LABEL[a.status]}</Badge>
            {a.suppressed_by && <Badge tone="neutral">Suppressed</Badge>}
          </span>
        }
        actions={
          <span className={styles.row}>
            <GatedButton
              operation="acknowledgeAlert"
              icon={<Check size={14} aria-hidden="true" />}
              disabledReason={a.status === 'open' ? null : 'Only an open alert can be acknowledged'}
              loading={actions.ack.isPending}
              onClick={() => void acknowledge()}
            >
              Acknowledge
            </GatedButton>
            <GatedButton
              operation="assignAlert"
              icon={<UserPlus size={14} aria-hidden="true" />}
              disabledReason={closed ? 'The alert is closed' : null}
              onClick={() => setDialog('assign')}
            >
              Assign
            </GatedButton>
            <GatedButton
              operation="linkAlertToCase"
              icon={<Link2 size={14} aria-hidden="true" />}
              onClick={() => setDialog('case')}
            >
              Link to case
            </GatedButton>
            <GatedButton
              operation="closeAlert"
              variant="danger"
              icon={<BellOff size={14} aria-hidden="true" />}
              disabledReason={closed ? 'The alert is already closed' : null}
              onClick={() => setDialog('close')}
            >
              Close
            </GatedButton>
          </span>
        }
      />
      <AlertingNav />
      <div className={styles.stack}>
        {stale && (
          <p role="alert" className={cx(styles.callout, styles.warning)}>
            This alert changed since it was opened. It was reloaded: check it and try again.
          </p>
        )}
        {coverage && <SessionCoverageNote coverage={coverage} />}
        {a.decoy_id && <InternalDecoyCallout decoyId={a.decoy_id} />}
        {firstSession && <ExposureCallout sessionId={firstSession} />}
        <section className={styles.callout} aria-label="Severity meaning">
          <strong>What {SEVERITY_LABEL[a.severity].toLowerCase()} means</strong>
          <span>{SEVERITY_MEANING[a.severity]}</span>
        </section>
        <div className={styles.grid}>
          <Card title="Alert">
            <dl className={styles.facts}>
              <dt>Rule</dt>
              <dd>
                {a.rule ? (
                  <Link
                    className="mono"
                    to={withGlobalParams(paths.alertRule(a.rule), location.search)}
                  >
                    {a.rule}
                  </Link>
                ) : (
                  '—'
                )}
              </dd>
              <dt>Raised</dt>
              <dd className="num">{formatTimestamp(a.raised_at)} UTC</dd>
              <dt>Decoy</dt>
              <dd>{a.decoy_id ? <EntityLink kind="decoy" id={a.decoy_id} /> : '—'}</dd>
              <dt>Source</dt>
              <dd>{a.source_ip ? <EntityLink kind="ip" id={a.source_ip} /> : '—'}</dd>
              <dt>Actor</dt>
              <dd>{a.actor_id ? <EntityLink kind="actor" id={a.actor_id} /> : '—'}</dd>
              <dt>Revision</dt>
              <dd className="num">{formatInt(a.revision)}</dd>
            </dl>
          </Card>
          <Card title="Triage">
            <dl className={styles.facts}>
              <dt>Assignee</dt>
              <dd>{a.assignee ?? 'Nobody'}</dd>
              <dt>Acknowledged</dt>
              <dd>
                {a.acknowledged_at
                  ? `${formatTimestamp(a.acknowledged_at)} UTC by ${a.acknowledged_by ?? 'unknown'}`
                  : 'No'}
              </dd>
              <dt>Case</dt>
              <dd>
                {a.case_id ? (
                  <Link
                    className="mono"
                    to={withGlobalParams(paths.case(a.case_id), location.search)}
                  >
                    {a.case_id}
                  </Link>
                ) : (
                  <Link to={paths.casesWithItem('alert', a.id)}>
                    <FolderPlus size={12} aria-hidden="true" /> Open a case with this alert
                  </Link>
                )}
              </dd>
              <dt>Closed</dt>
              <dd>
                {a.closed_at
                  ? `${formatTimestamp(a.closed_at)} UTC by ${a.closed_by ?? 'unknown'}${
                      a.close_reason ? `: ${CLOSE_REASON_LABEL[a.close_reason]}` : ''
                    }`
                  : 'No'}
              </dd>
              {a.close_comment && (
                <>
                  <dt>Comment</dt>
                  <dd className={styles.note}>{a.close_comment}</dd>
                </>
              )}
              {a.suppressed_by && (
                <>
                  <dt>Suppressed by</dt>
                  <dd>
                    <Link
                      to={withGlobalParams(paths.alertRouting('suppressions'), location.search)}
                      className="mono"
                    >
                      {a.suppressed_by}
                    </Link>
                  </dd>
                </>
              )}
            </dl>
          </Card>
        </div>
        <Card title="Evidence">
          <div className={styles.stack}>
            {a.sessions_cut && (
              <p style={{ margin: 0 }}>
                {typeof a.sessions_total === 'number'
                  ? `${formatInt((a.sessions ?? []).length)} sessions are listed of at least ${formatInt(a.sessions_total)}.`
                  : `${formatInt((a.sessions ?? []).length)} sessions are listed; the alert has more.`}{' '}
                {CUT_ALERT_RULE}
              </p>
            )}
            <ul className={styles.list} aria-label="Sessions of this alert">
              {(a.sessions ?? []).map((s) => (
                <li key={s}>
                  <EntityLink kind="session" id={s} />
                </li>
              ))}
            </ul>
            <div className={styles.row}>
              {a.source_ip && (
                <Link
                  className={styles.linkAction}
                  to={withGlobalParams(
                    paths.sessionsQuery(`source.ip:${quoteValue(a.source_ip)}`),
                    location.search,
                  )}
                >
                  Every session from this source
                </Link>
              )}
              {firstSession && (
                <Link
                  className={styles.linkAction}
                  to={withGlobalParams(paths.ruleDraftFromSession(firstSession), location.search)}
                >
                  Draft a detection rule from this session
                </Link>
              )}
            </div>
          </div>
        </Card>
      </div>
      {dialog === 'assign' && (
        <AssignDialog alert={a} onClose={() => setDialog(null)} onStale={onStale} />
      )}
      {dialog === 'case' && (
        <LinkCaseDialog
          alert={a}
          onClose={() => setDialog(null)}
          onStale={onStale}
          onUnsure={() => void res.refetch()}
          onLinked={setCoverage}
        />
      )}
      {dialog === 'close' && (
        <CloseDialog alert={a} onClose={() => setDialog(null)} onStale={onStale} />
      )}
    </Page>
  );
}
