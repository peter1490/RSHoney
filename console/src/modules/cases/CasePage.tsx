import { FileArchive, Pencil, RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router';
import { isApiError } from '@/api';
import type { AlertSessionCoverage, CaseView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Banner,
  Button,
  Card,
  CopyButton,
  describeError,
  ErrorState,
  Page,
  PageHeader,
  SeverityBadge,
  Skeleton,
  SkeletonText,
  type TabItem,
  TabPanel,
  Tabs,
  useToast,
  failureTitle,
  NotConfiguredNotice,
} from '@/components';
import { formatTimestamp } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { ExportDialog, SyncDialog } from './case/CaseDialogs';
import { EditCaseDialog } from './case/EditCaseDialog';
import { EvidencePanel, exportsOf } from './case/EvidencePanel';
import { HoldPanel } from './case/HoldPanel';
import { ItemsPanel, addBlocked } from './case/ItemsPanel';
import { TimelinePanel } from './case/TimelinePanel';
import { useAddCaseItem, useCase } from './data';
import { ITEM_KIND_LABEL, StatusBadge } from './ui';
import styles from './cases.module.css';
import { paths, parseAttach, type AttachTarget } from '@/app/paths';

type CaseTab = 'items' | 'timeline' | 'evidence';

function AttachBanner({
  c,
  target,
  onAttached,
}: {
  c: CaseView;
  target: AttachTarget;
  onAttached: (coverage: AlertSessionCoverage | null) => void;
}) {
  const add = useAddCaseItem();
  const toast = useToast();
  const setParams = useSetSearchParams();
  const access = useOperationAccess('addCaseItem');
  const blocked = addBlocked(c, access.allowed, access.reason);
  const already = (c.items ?? []).some((i) => i.kind === target.kind && i.ref_id === target.ref);
  const label = ITEM_KIND_LABEL[target.kind].toLowerCase();
  const attach = async () => {
    onAttached(null);
    try {
      const r = await add.add(c.id, { kind: target.kind, ref_id: target.ref });
      onAttached(r.body.evidence_sessions ?? null);
      toast.show({ title: `${ITEM_KIND_LABEL[target.kind]} attached`, tone: 'success' });
      setParams({ attach: null });
    } catch (err) {
      if (isApiError(err) && err.code === 'already_exists') setParams({ attach: null });
      toast.show({
        title: failureTitle(
          err,
          `The ${label} was not attached`,
          `Attaching the ${label}: outcome unknown`,
        ),
        description: describeError(err),
        tone: 'danger',
      });
    }
  };
  return (
    <Banner label="Item to attach">
      <span>
        {already ? 'Already attached: ' : 'Attach to this case: '}
        {ITEM_KIND_LABEL[target.kind]} <span className="mono">{target.ref}</span>
      </span>
      <span className={styles.bannerActions}>
        {!already && (
          <Button
            size="sm"
            variant="primary"
            loading={add.isPending}
            disabled={blocked !== null}
            title={blocked ?? undefined}
            onClick={() => void attach()}
          >
            Attach {label}
          </Button>
        )}
        <Button size="sm" variant="ghost" onClick={() => setParams({ attach: null })}>
          Dismiss
        </Button>
      </span>
    </Banner>
  );
}

function Details({ c }: { c: CaseView }) {
  return (
    <Card title="Details">
      <dl className={styles.kv}>
        <dt>State</dt>
        <dd>
          <StatusBadge status={c.status} />
        </dd>
        <dt>Severity</dt>
        <dd>{c.severity ? <SeverityBadge severity={c.severity} /> : 'Not set'}</dd>
        <dt>Assignee</dt>
        <dd className="mono">{c.assignee ?? 'Unassigned'}</dd>
        <dt>Tags</dt>
        <dd className="mono">{(c.tags ?? []).join(', ') || '—'}</dd>
        <dt>Opened</dt>
        <dd>
          {formatTimestamp(c.created_at)} by {c.created_by}
        </dd>
        <dt>Last change</dt>
        <dd>
          {formatTimestamp(c.updated_at)} by {c.updated_by}
        </dd>
        {c.status === 'closed' && (
          <>
            <dt>Closed</dt>
            <dd>{c.closed_at ? formatTimestamp(c.closed_at) : '—'}</dd>
            <dt>Resolution</dt>
            <dd className={styles.note}>{c.resolution ?? '—'}</dd>
          </>
        )}
        <dt>Case tool</dt>
        <dd>
          {c.external ? (
            <>
              <span className="mono">
                {c.external.system} {c.external.key}
              </span>
              <span className={styles.muted}>
                {' '}
                · synced {formatTimestamp(c.external.synced_at)}
              </span>
              {c.external.url && (
                <>
                  <br />
                  <span className={styles.mono}>{c.external.url}</span>{' '}
                  <CopyButton value={c.external.url} label="Copy the address in the case tool" />
                </>
              )}
            </>
          ) : (
            'Not synchronised'
          )}
        </dd>
      </dl>
      {c.description && (
        <>
          <h3 className="visually-hidden">Description</h3>
          <p className={styles.note}>{c.description}</p>
        </>
      )}
    </Card>
  );
}

/**
 * One case (docs/05 §2.13) on `getCase`: header with state, severity and assignee; changes
 * (`updateCase` with `If-Match`), two-way synchronisation (`syncCase`, confirmed) and evidence
 * export (`exportCaseEvidence`); tabs for items and notes, the timeline and evidence exports.
 * Tab, export and an item to attach (`attach`) are in the URL.
 */
export function CasePage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const q = useCase(id);
  const [tabParam] = useSearchParamState('tab', 'items');
  const [exportId] = useSearchParamState('export', '');
  const [attachParam] = useSearchParamState('attach', '');
  const setParams = useSetSearchParams();
  const [dialog, setDialog] = useState<'edit' | 'sync' | 'export' | null>(null);
  // `evidence_sessions` of the alert attached last: kept here, past the banner that attached it.
  const [coverage, setCoverage] = useState<AlertSessionCoverage | null>(null);
  const canEdit = useOperationAccess('updateCase');
  const canSync = useOperationAccess('syncCase');
  const canExport = useOperationAccess('exportCaseEvidence');
  const attach = parseAttach(attachParam);

  if (q.isPending)
    return (
      <Page>
        <div className={styles.skeleton} aria-busy="true" aria-label="Loading case">
          <Skeleton width={160} height={12} />
          <Skeleton width={420} height={28} />
        </div>
        <SkeletonText lines={10} lineHeight={16} />
      </Page>
    );
  if (q.isError)
    return (
      <Page>
        <PageHeader
          title={`Case ${id}`}
          breadcrumbs={[{ label: 'Cases', to: paths.cases }, { label: id }]}
        />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );
  const c = q.data;
  const exports = exportsOf(c);
  const tabs: TabItem<CaseTab>[] = [
    { id: 'items', label: 'Items and notes', count: (c.items ?? []).length },
    { id: 'timeline', label: 'Timeline', count: (c.timeline ?? []).length },
    { id: 'evidence', label: 'Evidence exports', count: exports.length },
  ];
  const tab: CaseTab = tabs.find((t) => t.id === tabParam)?.id ?? 'items';
  const setTab = (t: CaseTab) =>
    setParams({ tab: t === 'items' ? null : t, export: t === 'evidence' ? exportId : null }, false);

  return (
    <Page>
      <PageHeader
        breadcrumbs={[{ label: 'Cases', to: paths.cases }, { label: c.id }]}
        title={<span className={styles.title}>{c.title}</span>}
        meta={
          <span className={styles.headerMeta}>
            <StatusBadge status={c.status} />
            {c.legal_hold && <Badge tone="warning">Legal hold</Badge>}
            {c.severity && <SeverityBadge severity={c.severity} />}
            <span className="mono">{c.assignee ?? 'Unassigned'}</span>
            {c.external && <span className="mono">{c.external.key}</span>}
          </span>
        }
        description={<span className="mono">{c.id}</span>}
        actions={
          <>
            <Button
              size="sm"
              icon={<Pencil size={14} aria-hidden="true" />}
              disabled={!canEdit.allowed}
              title={canEdit.allowed ? undefined : canEdit.reason}
              onClick={() => setDialog('edit')}
            >
              Change
            </Button>
            <Button
              size="sm"
              icon={<RefreshCw size={14} aria-hidden="true" />}
              disabled={!canSync.allowed}
              title={canSync.allowed ? undefined : canSync.reason}
              onClick={() => setDialog('sync')}
            >
              Synchronise with the case tool
            </Button>
            <Button
              size="sm"
              icon={<FileArchive size={14} aria-hidden="true" />}
              disabled={!canExport.allowed}
              title={canExport.allowed ? undefined : canExport.reason}
              onClick={() => setDialog('export')}
            >
              Export evidence
            </Button>
          </>
        }
      />
      <NotConfiguredNotice operation="syncCase" consequence="This case is not synchronised." />
      {attach && <AttachBanner c={c} target={attach} onAttached={setCoverage} />}
      <div className={styles.split}>
        <div>
          <Tabs label="Case views" idPrefix="case" tabs={tabs} value={tab} onChange={setTab} />
          <TabPanel idPrefix="case" tabId={tab}>
            {tab === 'items' && <ItemsPanel c={c} coverage={coverage} onAttached={setCoverage} />}
            {tab === 'timeline' && <TimelinePanel c={c} />}
            {tab === 'evidence' && (
              <EvidencePanel
                c={c}
                exportId={exportId}
                onSelect={(x) => setParams({ export: x }, false)}
              />
            )}
          </TabPanel>
        </div>
        <div className={styles.side}>
          <Details c={c} />
          <HoldPanel
            c={c}
            reread={async () => {
              const fresh = await q.refetch();
              // A failed read keeps the old answer: that is not a fresh one.
              return fresh.isError ? null : (fresh.data ?? null);
            }}
          />
        </div>
      </div>
      {dialog === 'edit' && (
        <EditCaseDialog
          current={c}
          onClose={() => setDialog(null)}
          onReload={() => void q.refetch()}
        />
      )}
      {dialog === 'sync' && (
        <SyncDialog
          caseId={c.id}
          system={c.external?.system ?? null}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog === 'export' && (
        <ExportDialog
          caseId={c.id}
          onClose={() => setDialog(null)}
          onStarted={(x) => {
            setDialog(null);
            navigate(paths.caseEvidenceExport(c.id, x));
          }}
        />
      )}
    </Page>
  );
}
