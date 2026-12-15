import { Download } from 'lucide-react';
import type { EvidenceLink, SessionDetail } from '@/api/schemas';
import { usePermission } from '@/auth';
import { Button, Card, CopyButton, describeError, useToast } from '@/components';
import { useEvidenceDownload } from '../data';
import styles from './session.module.css';

const KIND_LABEL: Record<EvidenceLink['kind'], string> = {
  capture: 'Packet capture',
  request: 'Request body',
  response: 'Response body',
};

/**
 * The session's evidence links with their integrity hashes. The recording downloads through
 * `downloadObject` (needs `evidence.download`); request and response bodies are captured
 * content the API serves only as data, so they open in the timeline, never as a file.
 */
export function EvidenceTab({
  detail,
  onShowTransaction,
}: {
  detail: SessionDetail;
  onShowTransaction: (id: string) => void;
}) {
  const download = useEvidenceDownload();
  const decision = usePermission('evidence.download');
  const toast = useToast();
  const capture = detail.links.find((l) => l.kind === 'capture');
  const fail = (err: unknown) =>
    toast.show({ title: 'Download failed', description: describeError(err), tone: 'danger' });
  return (
    <div className={styles.panel}>
      <Card title="Recording">
        {capture ? (
          <div className={styles.toolbar}>
            <Button
              size="sm"
              variant="primary"
              icon={<Download size={13} aria-hidden="true" />}
              disabled={!decision.allowed}
              title={decision.allowed ? undefined : decision.reason}
              onClick={() => download(capture.href, `${detail.id}.pcap`).catch(fail)}
            >
              Packet capture
            </Button>
          </div>
        ) : (
          <p className={styles.txMeta}>No recording is stored for this session.</p>
        )}
      </Card>
      <Card title="Integrity">
        <table className={styles.table} aria-label="Integrity hashes">
          <thead>
            <tr>
              <th scope="col">Object</th>
              <th scope="col">SHA-256</th>
              <th scope="col">
                <span className="visually-hidden">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {detail.links.map((l) => (
              <tr key={`${l.kind}-${l.sha256}-${l.transaction ?? ''}`}>
                <td>{KIND_LABEL[l.kind]}</td>
                <td className={styles.mono}>{l.sha256}</td>
                <td>
                  <span className={styles.chips}>
                    <CopyButton value={l.sha256} label={`Copy hash of ${KIND_LABEL[l.kind]}`} />
                    {l.kind !== 'capture' && l.transaction && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => l.transaction && onShowTransaction(l.transaction)}
                      >
                        Show in timeline
                      </Button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
