import { Download } from 'lucide-react';
import { useDownloadObject } from '@/api/queries';
import type { Artifact, ArtifactVerdict, SessionDetail } from '@/api/types';
import { usePermission } from '@/auth';
import { Badge, Button, EmptyState, useToast, type BadgeTone } from '@/components';
import { formatBytes } from '@/lib/bytes';
import { EntityLink } from '@/investigation';
import styles from './session.module.css';

const VERDICT_TONE: Record<ArtifactVerdict, BadgeTone> = {
  malicious: 'danger',
  suspicious: 'warning',
  clean: 'success',
  pending: 'neutral',
};

function ArtifactRow({
  a,
  canDownload,
  reason,
  onDownload,
}: {
  a: Artifact;
  canDownload: boolean;
  reason: string;
  onDownload: (a: Artifact) => void;
}) {
  return (
    <tr>
      <td>
        <span className="mono">{a.fileName}</span>
        <div className={styles.txMeta}>
          {a.kind} · {a.mimeType} · {formatBytes(a.size)}
        </div>
      </td>
      <td>
        <EntityLink kind="artifact" id={a.sha256} />
      </td>
      <td>
        <Badge tone={VERDICT_TONE[a.verdict]}>{a.verdict}</Badge>
        {a.family && <div className={styles.txMeta}>{a.family}</div>}
      </td>
      <td className={styles.mono}>{a.sourceUrl ?? '—'}</td>
      <td className={styles.mono}>{a.c2.length ? a.c2.join(', ') : '—'}</td>
      <td>
        <Button
          size="sm"
          icon={<Download size={13} aria-hidden="true" />}
          disabled={!canDownload}
          title={canDownload ? 'Download (inert placeholder in mock data)' : reason}
          onClick={() => onDownload(a)}
        >
          Download
        </Button>
      </td>
    </tr>
  );
}

/** Files dropped or fetched during the session, with verdicts and extracted C2. */
export function FilesTab({ detail }: { detail: SessionDetail }) {
  const download = useDownloadObject();
  const decision = usePermission('download_evidence');
  const toast = useToast();
  if (detail.artifacts.length === 0)
    return <EmptyState title="No file was dropped or fetched in this session" />;
  const onDownload = (a: Artifact) => {
    download(a.sha256, `${a.sha256}.bin`).catch((err: unknown) =>
      toast.show({
        title: 'Download failed',
        description: err instanceof Error ? err.message : String(err),
        tone: 'danger',
      }),
    );
  };
  return (
    <div className={styles.panel}>
      <table className={styles.table} aria-label="Files">
        <thead>
          <tr>
            <th scope="col">File</th>
            <th scope="col">SHA-256</th>
            <th scope="col">Verdict</th>
            <th scope="col">Obtained from</th>
            <th scope="col">C2</th>
            <th scope="col">
              <span className="visually-hidden">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {detail.artifacts.map((a) => (
            <ArtifactRow
              key={a.sha256}
              a={a}
              canDownload={decision.allowed}
              reason={decision.reason}
              onDownload={onDownload}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}
