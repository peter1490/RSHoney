import { Download, RefreshCw } from 'lucide-react';
import { Link, useParams } from 'react-router';
import type { ReportView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Card,
  CopyButton,
  ErrorState,
  Page,
  PageHeader,
  Skeleton,
  SkeletonText,
  describeError,
  useToast,
} from '@/components';
import { formatInt, formatTimestamp, truncateMiddle } from '@/lib/format';
import { Subject } from './columns';
import { useReport, useReportDownload } from './data';
import { reportPaths } from './paths';
import {
  Banner,
  FORMAT_EXTENSION,
  FORMAT_LABEL,
  KIND_LABEL,
  RENDER_STATE_LABEL,
  RenderBadge,
} from './ui';
import styles from './reports.module.css';

/** Why the rendered file cannot be saved now, or null. */
export function downloadBlocked(
  r: ReportView,
  access: { allowed: boolean; reason: string },
): string | null {
  if (!r.status.output) return 'Nothing rendered yet';
  if (!access.allowed) return access.reason;
  return null;
}

/** A file name for the rendered report: its identifier and the format's extension. */
export const fileNameOf = (r: ReportView) => `${r.id}.${FORMAT_EXTENSION[r.format]}`;

/**
 * One report (docs/05 §2.15) on `getReport`: what it covers, the state of its rendering (asked
 * again while queued or running, and on "Check again"), and the rendered file's type, size and
 * digest. The contract serves no rendered content to read in the console; the file is saved
 * through `downloadObject` as an attachment, never opened here.
 */
export function ReportPage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const first = useReport(id, false);
  const waiting = first.data?.status.state === 'queued' || first.data?.status.state === 'running';
  const q = useReport(id, waiting);
  const canDownload = useOperationAccess('downloadObject');
  const download = useReportDownload();

  if (q.isPending)
    return (
      <Page>
        <div className={styles.skeleton} aria-busy="true" aria-label="Loading report">
          <Skeleton width={160} height={12} />
          <Skeleton width={420} height={28} />
        </div>
        <SkeletonText lines={8} lineHeight={16} />
      </Page>
    );
  if (q.isError)
    return (
      <Page>
        <PageHeader
          title={`Report ${id}`}
          breadcrumbs={[{ label: 'Reports', to: reportPaths.list }, { label: id }]}
        />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );

  const r = q.data;
  const s = r.status;
  const blocked = downloadBlocked(r, canDownload);
  const save = async () => {
    if (!s.output) return;
    try {
      await download(s.output.sha256, fileNameOf(r));
    } catch (err) {
      toast.show({ title: 'Download failed', description: describeError(err), tone: 'danger' });
    }
  };

  return (
    <Page>
      <PageHeader
        breadcrumbs={[{ label: 'Reports', to: reportPaths.list }, { label: r.id }]}
        title={<span className={styles.title}>{r.title}</span>}
        meta={
          <span className={styles.headerMeta}>
            <span>{KIND_LABEL[r.kind]}</span>
            <RenderBadge state={s.state} />
          </span>
        }
        description={
          <span className="num">
            {formatTimestamp(r.period.from)} – {formatTimestamp(r.period.to)} (UTC)
          </span>
        }
        actions={
          <Button
            size="sm"
            variant="primary"
            icon={<Download size={14} aria-hidden="true" />}
            disabled={blocked !== null}
            title={blocked ?? undefined}
            onClick={() => void save()}
          >
            Download the report
          </Button>
        }
      />
      <div className={styles.split}>
        <div className={styles.panel}>
          <Card title="Rendering">
            <dl className={styles.kv} aria-label="Rendering state">
              <dt>State</dt>
              <dd>{RENDER_STATE_LABEL[s.state]}</dd>
              {s.finished_at && (
                <>
                  <dt>Finished</dt>
                  <dd>{formatTimestamp(s.finished_at)}</dd>
                </>
              )}
              {s.detail && (
                <>
                  <dt>Detail</dt>
                  <dd className={styles.note}>{s.detail}</dd>
                </>
              )}
              {s.output && (
                <>
                  <dt>File</dt>
                  <dd>
                    <span className={styles.mono}>{s.output.media_type}</span>,{' '}
                    {formatInt(s.output.size)} bytes
                  </dd>
                  <dt>SHA-256</dt>
                  <dd className={styles.actions}>
                    <span className={styles.mono} title={s.output.sha256}>
                      {truncateMiddle(s.output.sha256, 24)}
                    </span>
                    <CopyButton value={s.output.sha256} label="Copy the digest" />
                  </dd>
                </>
              )}
              <dt>Job</dt>
              <dd className={styles.mono}>{s.job}</dd>
            </dl>
            {(s.state === 'queued' || s.state === 'running') && (
              <div role="status" aria-label="Rendering progress" className={styles.actions}>
                <span className={styles.muted}>
                  {s.state === 'queued' ? 'Waiting for the renderer.' : 'The renderer is working.'}{' '}
                  This page asks again every few seconds.
                </span>
                <Button
                  size="sm"
                  icon={<RefreshCw size={14} aria-hidden="true" />}
                  loading={q.isFetching}
                  onClick={() => void q.refetch()}
                >
                  Check again
                </Button>
              </div>
            )}
          </Card>
          <Banner label="Reading the report">
            The console does not display rendered reports: download the file and open it with a
            viewer outside the console.
          </Banner>
        </div>
        <div className={styles.panel}>
          <Card title="What it covers">
            <dl className={styles.kv} aria-label="Report details">
              <dt>Kind</dt>
              <dd>{KIND_LABEL[r.kind]}</dd>
              {r.subject && (
                <>
                  <dt>Subject</dt>
                  <dd>
                    <Subject kind={r.kind} subject={r.subject} />
                  </dd>
                </>
              )}
              <dt>Period</dt>
              <dd className="num">
                {formatTimestamp(r.period.from)} – {formatTimestamp(r.period.to)}
              </dd>
              <dt>Format</dt>
              <dd>{FORMAT_LABEL[r.format]}</dd>
              <dt>Requested</dt>
              <dd>
                {formatTimestamp(r.requested_at)} by {r.requested_by}
              </dd>
              {r.schedule_id && (
                <>
                  <dt>Schedule</dt>
                  <dd>
                    <Link to={reportPaths.schedule(r.schedule_id)} className={styles.refLink}>
                      {r.schedule_id}
                    </Link>
                  </dd>
                </>
              )}
              <dt>Platform internals</dt>
              <dd>
                {r.include_internals
                  ? 'Kept: the report may name our decoys and sensors'
                  : 'Withheld: scrubbed of decoy addresses, sensor identities and internal names'}
              </dd>
              <dt>Redactions</dt>
              <dd>
                {r.redactions === 0
                  ? 'None'
                  : `${formatInt(r.redactions)} in the title and subject`}
              </dd>
            </dl>
          </Card>
        </div>
      </div>
    </Page>
  );
}
