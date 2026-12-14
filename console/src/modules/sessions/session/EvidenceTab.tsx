import { Download } from 'lucide-react';
import { useDownloadObject } from '@/api/queries';
import type { SessionDetail } from '@/api/types';
import { usePermission } from '@/auth';
import { Button, Card, CopyButton, useToast } from '@/components';
import { formatBytes } from '@/lib/bytes';
import { formatTimestamp } from '@/lib/format';
import styles from './session.module.css';

/** Packet capture with decryption keys, integrity hashes and the custody record. */
export function EvidenceTab({ detail }: { detail: SessionDetail }) {
  const ev = detail.evidence;
  const download = useDownloadObject();
  const decision = usePermission('download_evidence');
  const toast = useToast();
  const fail = (err: unknown) =>
    toast.show({
      title: 'Download failed',
      description: err instanceof Error ? err.message : String(err),
      tone: 'danger',
    });
  return (
    <div className={`${styles.panel} ${styles.split}`}>
      <Card title="Capture">
        <div className={styles.toolbar}>
          <Button
            size="sm"
            variant="primary"
            icon={<Download size={13} aria-hidden="true" />}
            disabled={!decision.allowed}
            title={decision.allowed ? undefined : decision.reason}
            onClick={() =>
              download(
                ev.pcap.sha256,
                `${detail.session.id}.pcap`,
                'application/vnd.tcpdump.pcap',
              ).catch(fail)
            }
          >
            Packet capture ({formatBytes(ev.pcap.size)})
          </Button>
          {ev.tlsKeys && (
            <Button
              size="sm"
              icon={<Download size={13} aria-hidden="true" />}
              disabled={!decision.allowed}
              title={decision.allowed ? 'NSS key log for Wireshark' : decision.reason}
              onClick={() =>
                ev.tlsKeys &&
                download(ev.tlsKeys.sha256, `${detail.session.id}.keylog`, 'text/plain').catch(fail)
              }
            >
              TLS key log
            </Button>
          )}
        </div>
        <p className={styles.txMeta} style={{ marginTop: 'var(--space-4)' }}>
          Stored at <span className="mono">{ev.pcap.uri}</span>
        </p>
        <h3 className={styles.txMeta} style={{ margin: 'var(--space-5) 0 var(--space-3)' }}>
          Integrity
        </h3>
        <table className={styles.table} aria-label="Integrity hashes">
          <thead>
            <tr>
              <th scope="col">Object</th>
              <th scope="col">SHA-256</th>
              <th scope="col">
                <span className="visually-hidden">Copy</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {ev.integrity.map((h) => (
              <tr key={h.label}>
                <td>{h.label}</td>
                <td className={styles.mono}>{h.value}</td>
                <td>
                  <CopyButton value={h.value} label={`Copy hash of ${h.label}`} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <Card title="Custody record">
        <ol className={styles.custody}>
          {ev.custody.map((c, i) => (
            <li key={i}>
              <span className={styles.custodyTime}>{formatTimestamp(c.at, true)}</span>
              {c.action} <span className={styles.txMeta}>by {c.by}</span>
            </li>
          ))}
        </ol>
      </Card>
    </div>
  );
}
