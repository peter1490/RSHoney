import { Download, RefreshCw } from 'lucide-react';
import type { CaseView, EvidenceExportView } from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Banner,
  Button,
  Card,
  CopyButton,
  describeError,
  EmptyState,
  ErrorState,
  LoadMore,
  SkeletonText,
  useToast,
} from '@/components';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useCaseEvidenceExport, useCaseEvidenceExports, usePackageFileDownload } from '../data';
import styles from '../cases.module.css';

/** Evidence exports as the case's timeline records them: what every reader of the case sees. */
export function exportsOf(c: CaseView): { id: string; at: string; by: string }[] {
  return (c.timeline ?? [])
    .filter((e) => e.action === 'evidence_exported' && e.detail)
    .map((e) => ({ id: e.detail ?? '', at: e.at, by: e.by }))
    .reverse();
}

/** Last path component of a file in the package, for the saved name. */
function baseName(name: string): string {
  return name.split('/').pop() || name;
}

function CustodyRecord({ c, x }: { c: CaseView; x: EvidenceExportView }) {
  return (
    <ol className={styles.timeline} aria-label="Custody record">
      <li>
        <span className={styles.time}>{formatTimestamp(c.created_at)}</span>
        <strong>Case opened</strong> <span className={styles.muted}>by {c.created_by}</span>
      </li>
      <li>
        <span className={styles.time}>{formatTimestamp(x.requested_at)}</span>
        <strong>Exported</strong> <span className={styles.muted}>by {x.requested_by}</span>
        <div>{x.reason}</div>
      </li>
      {x.redact_internals && (
        <li>
          <span className={styles.time}>{formatTimestamp(x.requested_at)}</span>
          <strong>Redacted</strong>{' '}
          <span className={styles.muted}>operational-security filter applied to the documents</span>
        </li>
      )}
    </ol>
  );
}

function ExportView({ c, exportId }: { c: CaseView; exportId: string }) {
  const q = useCaseEvidenceExport(c.id, exportId, true);
  const download = usePackageFileDownload();
  const access = useOperationAccess('downloadObject');
  const toast = useToast();
  if (q.isPending) return <SkeletonText lines={6} lineHeight={16} />;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} compact />;
  const x = q.data;
  const job = x.status ?? null;
  const manifest = job?.manifest ?? null;
  const save = (sha: string, name: string) =>
    download(sha, baseName(name)).catch((err: unknown) =>
      toast.show({ title: 'Download failed', description: describeError(err), tone: 'danger' }),
    );
  return (
    <div className={styles.panel}>
      <dl className={styles.kv} aria-label="Export">
        <dt>Export</dt>
        <dd className="mono">{x.id}</dd>
        <dt>Requested</dt>
        <dd>
          {formatTimestamp(x.requested_at)} by {x.requested_by}
        </dd>
        <dt>Reason</dt>
        <dd>{x.reason}</dd>
        <dt>Case revision</dt>
        <dd className="num">{x.case_revision}</dd>
        <dt>Documents</dt>
        <dd>
          {x.redact_internals
            ? 'Scrubbed of decoy addresses, sensor identities and internal host names'
            : 'As recorded (not redacted)'}
        </dd>
        <dt>Packaging job</dt>
        <dd className="mono">{x.job}</dd>
      </dl>
      {!job && <Banner tone="warning">The packager no longer knows this job.</Banner>}
      {job?.state === 'queued' && (
        <Banner label="Packaging">
          <span>Packaging in the background. The manifest appears once it is ready.</span>
          <span className={styles.bannerActions}>
            <Button
              size="sm"
              icon={<RefreshCw size={13} aria-hidden="true" />}
              loading={q.isFetching}
              onClick={() => void q.refetch()}
            >
              Check again
            </Button>
          </span>
        </Banner>
      )}
      {job?.state === 'failed' && (
        <Banner tone="danger">Packaging failed{job.detail ? `: ${job.detail}` : '.'}</Banner>
      )}
      {manifest && (
        <>
          <Card
            title="Manifest"
            subtitle={`${manifest.format} · ${manifest.files.length} files · created ${formatTimestamp(manifest.created)} by ${manifest.created_by}`}
          >
            <dl className={styles.kv}>
              <dt>Manifest SHA-256</dt>
              <dd>
                <span className={styles.mono}>{manifest.manifest_sha256}</span>{' '}
                <CopyButton value={manifest.manifest_sha256} label="Copy the manifest hash" />
              </dd>
              <dt>Reference</dt>
              <dd className="mono">{manifest.reference}</dd>
            </dl>
            <table className={styles.table} aria-label="Files of the package">
              <thead>
                <tr>
                  <th scope="col">File</th>
                  <th scope="col">Type</th>
                  <th scope="col">Size</th>
                  <th scope="col">SHA-256</th>
                  <th scope="col">
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {manifest.files.map((f) => (
                  <tr key={f.name}>
                    <td className={styles.mono}>
                      {f.name} {f.redacted && <Badge tone="warning">Redacted</Badge>}
                    </td>
                    <td className={styles.mono}>{f.media_type}</td>
                    <td className="num">{formatInt(f.size)} B</td>
                    <td className={styles.mono}>{f.sha256}</td>
                    <td>
                      <span className={styles.actions}>
                        <CopyButton value={f.sha256} label={`Copy the hash of ${f.name}`} />
                        <Button
                          size="sm"
                          variant="ghost"
                          icon={<Download size={13} aria-hidden="true" />}
                          disabled={!access.allowed}
                          title={access.allowed ? undefined : access.reason}
                          aria-label={`Download ${f.name}`}
                          onClick={() => void save(f.sha256, f.name)}
                        >
                          Download
                        </Button>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
          <Card
            title="Custody record"
            subtitle="Also in the package as custody.json, with its hash above"
          >
            <CustodyRecord c={c} x={x} />
          </Card>
        </>
      )}
    </div>
  );
}

/**
 * Evidence exports of a case: every one with who asked and why (`listCaseEvidenceExports`), and
 * one of them (`getCaseEvidenceExport`, an audited read) with the package's files and their
 * SHA-256, the manifest hash and the custody record. Files are saved only through the API's
 * download operation (`downloadObject`), as attachments; nothing is opened in the console.
 */
export function EvidencePanel({
  c,
  exportId,
  onSelect,
}: {
  c: CaseView;
  exportId: string;
  onSelect: (id: string) => void;
}) {
  const access = useOperationAccess('getCaseEvidenceExport');
  const listAccess = useOperationAccess('listCaseEvidenceExports');
  const exports = useCaseEvidenceExports(c.id, listAccess.allowed);
  const selected = exportId || exports.rows[0]?.id || '';
  if (!listAccess.allowed)
    return (
      <div className={styles.panel}>
        <Banner tone="warning">{listAccess.reason}: evidence exports are not shown.</Banner>
      </div>
    );
  if (exports.isError)
    return (
      <div className={styles.panel}>
        <ErrorState error={exports.error} onRetry={() => void exports.refetch()} />
      </div>
    );
  if (exports.isPending) return <SkeletonText lines={6} lineHeight={16} />;
  if (exports.rows.length === 0 && !exportId)
    return (
      <div className={styles.panel}>
        <EmptyState
          compact
          title="No evidence export yet"
          description="Export evidence to package the case with a SHA-256 manifest and a custody record."
        />
      </div>
    );
  return (
    <div className={styles.split}>
      <div className={styles.panel}>
        {access.allowed ? (
          selected && <ExportView key={selected} c={c} exportId={selected} />
        ) : (
          <Banner tone="warning">{access.reason}: evidence exports are an audited read.</Banner>
        )}
      </div>
      <div className={styles.panel}>
        <Card title="Exports">
          <ul className={styles.timeline} aria-label="Evidence exports">
            {exports.rows.map((e) => (
              <li key={e.id}>
                <span className={styles.time}>
                  {formatTimestamp(e.requested_at)} · {e.requested_by}
                </span>
                <Button
                  size="sm"
                  variant="ghost"
                  pressed={e.id === selected}
                  onClick={() => onSelect(e.id)}
                >
                  <span className="mono">{e.id}</span>
                </Button>
                <div>
                  {e.reason}{' '}
                  <span className={styles.muted}>
                    {e.redact_internals ? '(scrubbed)' : '(as recorded)'}
                  </span>
                </div>
              </li>
            ))}
          </ul>
          <LoadMore
            hasNext={exports.hasNextPage}
            loading={exports.isFetchingNextPage}
            onLoad={() => void exports.fetchNextPage()}
            label="Load more exports"
          />
        </Card>
      </div>
    </div>
  );
}
