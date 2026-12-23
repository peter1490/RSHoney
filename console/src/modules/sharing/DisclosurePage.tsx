import { Download } from 'lucide-react';
import { useParams } from 'react-router';
import { isApiError } from '@/api';
import type { DisclosureState, ManifestFile, TwoPersonVerdict } from '@/api/schemas';
import { useNowTicking } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Banner,
  Button,
  Card,
  CopyButton,
  describeError,
  ErrorState,
  Page,
  PageHeader,
  Skeleton,
  SkeletonText,
  useToast,
} from '@/components';
import { EntityLink } from '@/investigation';
import { formatInt, formatTimestamp, truncateMiddle } from '@/lib/format';
import { useDecideDisclosure, useDisclosure, usePackageFileDownload } from './data';
import { TwoPersonPanel, type RequestState } from './TwoPersonPanel';
import { DELIVERY_LABEL, DisclosureStateBadge, RECIPIENT_KIND_LABEL } from './ui';
import styles from './sharing.module.css';
import { paths } from '@/app/paths';

const REQUEST_STATE: Record<DisclosureState, RequestState> = {
  pending_approval: 'pending',
  approved: 'approved',
  rejected: 'rejected',
  expired: 'expired',
};

/**
 * One disclosure package (W7) on `getDisclosure`: what it contains (the manifest, each file
 * downloadable through `downloadObject` and saved, never opened), what was withheld (redactions,
 * internals, the sessions behind it), the two-person decision (`decideDisclosure`, `If-Match`)
 * and the delivery state.
 */
export function DisclosurePage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const now = useNowTicking();
  const q = useDisclosure(id);
  const canDecide = useOperationAccess('decideDisclosure');
  const canDownload = useOperationAccess('downloadObject');
  const { decide } = useDecideDisclosure();
  const download = usePackageFileDownload();

  if (q.isPending)
    return (
      <Page>
        <div className={styles.skeleton} aria-busy="true" aria-label="Loading disclosure">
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
          title={`Disclosure ${id}`}
          breadcrumbs={[{ label: 'Sharing', to: paths.sharingTab('disclosures') }, { label: id }]}
        />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );

  const d = q.data;
  const files = d.package.files;
  const redactedFiles = files.filter((f) => f.redacted);

  const save = async (f: ManifestFile) => {
    try {
      await download(f.sha256, f.name);
    } catch (err) {
      toast.show({ title: 'Download failed', description: describeError(err), tone: 'danger' });
    }
  };

  const onDecide = async (verdict: TwoPersonVerdict, comment: string | null) => {
    try {
      await decide(d, { verdict, comment });
      toast.show({
        title: verdict === 'approve' ? 'Disclosure approved' : 'Disclosure rejected',
        description:
          verdict === 'approve'
            ? `The package for ${d.recipient} may now be delivered.`
            : 'Nothing was sent.',
        tone: verdict === 'approve' ? 'success' : 'info',
      });
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) void q.refetch();
      throw err;
    }
  };

  return (
    <Page>
      <PageHeader
        breadcrumbs={[{ label: 'Sharing', to: paths.sharingTab('disclosures') }, { label: d.id }]}
        title={<span className={styles.title}>{d.title}</span>}
        meta={
          <span className={styles.headerMeta}>
            <DisclosureStateBadge state={d.effective_state} />
            <span>{DELIVERY_LABEL[d.delivery]}</span>
          </span>
        }
        description={
          <span>
            For {d.recipient} ({RECIPIENT_KIND_LABEL[d.recipient_kind]}), about {d.product}
          </span>
        }
      />
      {d.effective_state === 'pending_approval' && (
        <Banner tone="warning" label="Not sent">
          Nothing leaves the organisation until a second person approves this package.
        </Banner>
      )}
      <div className={styles.split}>
        <div className={styles.panel}>
          <Card
            title="What it contains"
            subtitle={`Package ${d.package.reference}, format ${d.package.format}`}
          >
            <table className={styles.table} aria-label="Files of the package">
              <thead>
                <tr>
                  <th scope="col">File</th>
                  <th scope="col">Type</th>
                  <th scope="col">Size</th>
                  <th scope="col">SHA-256</th>
                  <th scope="col">Redacted</th>
                  <th scope="col">
                    <span className="visually-hidden">Download</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {files.map((f) => (
                  <tr key={f.name}>
                    <td className={styles.mono}>{f.name}</td>
                    <td className={styles.mono}>{f.media_type}</td>
                    <td className="num">{formatInt(f.size)} B</td>
                    <td className={styles.mono} title={f.sha256}>
                      {truncateMiddle(f.sha256, 20)}
                    </td>
                    <td>{f.redacted ? 'Yes' : 'No'}</td>
                    <td>
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={<Download size={14} aria-hidden="true" />}
                        disabled={!canDownload.allowed}
                        title={canDownload.allowed ? undefined : canDownload.reason}
                        aria-label={`Download ${f.name}`}
                        onClick={() => void save(f)}
                      >
                        Download
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <dl className={styles.kv} aria-label="Package">
              <dt>Built</dt>
              <dd>
                {formatTimestamp(d.package.created)} by {d.package.created_by}
              </dd>
              <dt>Manifest digest</dt>
              <dd className={styles.actions}>
                <span className={styles.mono}>{truncateMiddle(d.package.manifest_sha256, 24)}</span>
                <CopyButton value={d.package.manifest_sha256} label="Copy the manifest digest" />
              </dd>
              <dt>Protocol</dt>
              <dd className={styles.mono}>{d.protocol}</dd>
            </dl>
          </Card>
          <Card title="What was withheld">
            <dl className={styles.kv} aria-label="Withheld">
              <dt>Redactions</dt>
              <dd>
                {d.redactions === 0
                  ? 'None'
                  : `${formatInt(d.redactions)} values replaced (decoy addresses and names)`}
                {redactedFiles.length > 0 && `, in ${redactedFiles.map((f) => f.name).join(', ')}`}
              </dd>
              <dt>Platform internals</dt>
              <dd>
                {d.include_internals
                  ? 'Kept: the package names our decoys and internal details'
                  : 'Withheld: no decoy, sensor or internal name'}
              </dd>
              <dt>Sessions behind it</dt>
              <dd>
                {(d.sessions ?? []).length === 0 ? (
                  'None'
                ) : (
                  <span className={styles.actions}>
                    {(d.sessions ?? []).map((s) => (
                      <EntityLink key={s} kind="session" id={s} plain />
                    ))}
                  </span>
                )}
                <div className={styles.muted}>
                  Internal references: the recipient sees the material, not these identifiers.
                </div>
              </dd>
              {d.novelty_candidate && (
                <>
                  <dt>Novelty candidate</dt>
                  <dd className={styles.mono}>{d.novelty_candidate}</dd>
                </>
              )}
            </dl>
          </Card>
        </div>
        <div className={styles.panel}>
          <TwoPersonPanel
            approval={d.approval}
            state={REQUEST_STATE[d.effective_state]}
            access={canDecide}
            what="this disclosure"
            approveText={`The package will be released for delivery to ${d.recipient}, outside the organisation.`}
            now={now}
            onDecide={onDecide}
          />
          <Card title="Delivery">
            <dl className={styles.kv} aria-label="Delivery state">
              <dt>State</dt>
              <dd>{DELIVERY_LABEL[d.delivery]}</dd>
              {d.delivery_detail && (
                <>
                  <dt>Detail</dt>
                  <dd className={styles.note}>{d.delivery_detail}</dd>
                </>
              )}
            </dl>
          </Card>
        </div>
      </div>
    </Page>
  );
}
