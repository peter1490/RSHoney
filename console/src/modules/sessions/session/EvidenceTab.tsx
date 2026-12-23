import { Briefcase, Download } from 'lucide-react';
import { useLocation } from 'react-router';
import type { EvidenceLink, SessionDetail } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { paths } from '@/app/paths';
import { usePermission } from '@/auth';
import {
  ActionLink,
  Button,
  Card,
  CopyButton,
  describeError,
  SkeletonText,
  useToast,
} from '@/components';
import { withheldText } from '@/domain/withheld';
import { useEvidenceDownload, useSessionCustody } from '../data';
import { CustodyCard } from './CustodyCard';
import type { TxView } from './model';
import styles from './session.module.css';

const KIND_LABEL: Record<EvidenceLink['kind'], string> = {
  // The link the API calls `capture` is the recording's sealed manifest, not the packets.
  capture: 'Recording manifest',
  request: 'Request body',
  response: 'Response body',
};

/**
 * The session's evidence (docs/05 §2.3 "Evidence", §2.13): the recording, the integrity hash of
 * every captured object, the custody record (`getSessionCustody`: sealed manifest, seal check,
 * chain position, artifacts, audit trail), and the export that carries them out of the platform
 * (a case's evidence export, with hashes and custody). The packet capture (an artifact the
 * recording's manifest lists, so named by the custody record) and the manifest itself (the
 * session's `capture` link) download through `downloadObject` (needs `evidence.download`); the
 * API withholds the capture of a session that holds a credential from whoever may not read
 * clear passwords. Request and response bodies are captured content the API serves only as
 * data, so they open in the timeline, never as a file.
 */
export function EvidenceTab({
  detail,
  transactions,
  onShowTransaction,
}: {
  detail: SessionDetail;
  transactions: readonly TxView[];
  onShowTransaction: (id: string) => void;
}) {
  const location = useLocation();
  const download = useEvidenceDownload();
  const decision = usePermission('evidence.download');
  const cases = usePermission('cases.write');
  const toast = useToast();
  const manifest = detail.links.find((l) => l.kind === 'capture');
  const custody = useSessionCustody(detail.id);
  const captures =
    custody.data?.recording?.artifacts.filter((a) => a.kind === 'packet_capture') ?? [];
  const fail = (err: unknown) =>
    toast.show({ title: 'Download failed', description: describeError(err), tone: 'danger' });
  const linked = new Set(detail.links.map((l) => `${l.transaction ?? ''}:${l.sha256}`));
  // Digests the transactions name that no evidence link repeats (bodies stored by hash).
  const digests = transactions.flatMap((t) =>
    [['request', t.record.request_sha256] as const, ['response', t.record.response_sha256] as const]
      .filter(
        (d): d is readonly ['request' | 'response', string] =>
          typeof d[1] === 'string' && !linked.has(`${t.id}:${d[1]}`),
      )
      .map(([kind, sha]) => ({ kind, sha, tx: t })),
  );
  return (
    <div className={styles.panel}>
      <div className={styles.split}>
        <Card title="Recording">
          {manifest ? (
            <div className={styles.panel}>
              {custody.isPending ? (
                <SkeletonText lines={1} lineHeight={24} />
              ) : captures.length === 0 ? (
                <p className={styles.txMeta}>
                  {custody.isError
                    ? 'The custody record could not be read, so the packet capture is not known.'
                    : 'The manifest lists no packet capture.'}
                </p>
              ) : (
                captures.map((a) => (
                  <div key={a.sha256} className={styles.panel}>
                    <div className={styles.toolbar}>
                      <Button
                        size="sm"
                        variant="primary"
                        icon={<Download size={13} aria-hidden="true" />}
                        disabled={!decision.allowed || !a.held || !!a.withheld}
                        title={
                          !decision.allowed
                            ? decision.reason
                            : a.withheld
                              ? withheldText(a.withheld)
                              : a.held
                                ? undefined
                                : 'The object store does not hold this capture'
                        }
                        onClick={() =>
                          download(`/api/v1/objects/${a.sha256}`, `${detail.id}-${a.name}`).catch(
                            fail,
                          )
                        }
                      >
                        Packet capture
                      </Button>
                      <span className={styles.mono}>{a.sha256}</span>
                    </div>
                    {a.withheld && (
                      <p className={styles.txMeta} role="note">
                        {withheldText(a.withheld)}
                      </p>
                    )}
                  </div>
                ))
              )}
              <div className={styles.toolbar}>
                <Button
                  size="sm"
                  icon={<Download size={13} aria-hidden="true" />}
                  disabled={!decision.allowed}
                  title={decision.allowed ? undefined : decision.reason}
                  onClick={() => download(manifest.href, `${detail.id}-manifest.json`).catch(fail)}
                >
                  Recording manifest
                </Button>
                <span className={styles.mono}>{manifest.sha256}</span>
              </div>
            </div>
          ) : (
            <p className={styles.txMeta}>No recording is stored for this session.</p>
          )}
        </Card>
        <Card
          title="Export with custody"
          subtitle="Evidence leaves the platform through a case: a package with every hash and the custody record"
        >
          <div className={styles.toolbar}>
            <ActionLink
              to={withGlobalParams(paths.casesWithItem('session', detail.id), location.search)}
              icon={<Briefcase size={13} aria-hidden="true" />}
              disabled={!cases.allowed}
              title={
                cases.allowed
                  ? 'Attach this session to a case, then export its evidence'
                  : cases.reason
              }
            >
              Add to a case
            </ActionLink>
          </div>
        </Card>
      </div>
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
            {digests.map((d) => (
              <tr key={`${d.kind}-${d.sha}-${d.tx.id}`}>
                <td>
                  {KIND_LABEL[d.kind]} #{d.tx.seq}
                </td>
                <td className={styles.mono}>{d.sha}</td>
                <td>
                  <span className={styles.chips}>
                    <CopyButton
                      value={d.sha}
                      label={`Copy hash of ${KIND_LABEL[d.kind]} ${d.tx.seq}`}
                    />
                    <Button size="sm" variant="ghost" onClick={() => onShowTransaction(d.tx.id)}>
                      Show in timeline
                    </Button>
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <CustodyCard detail={detail} />
    </div>
  );
}
