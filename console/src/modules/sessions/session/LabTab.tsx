import { useMemo } from 'react';
import type {
  LabComparison,
  LabReplayResult,
  LabReplayStatus,
  ReferenceResponse,
  SessionDetail,
} from '@/api/schemas';
import {
  Badge,
  Banner,
  Button,
  ButtonGroup,
  Card,
  CopyButton,
  EmptyState,
  ErrorState,
  KeyValues,
  Skeleton,
  SkeletonText,
  type BadgeTone,
} from '@/components';
import {
  ByteDiffViewer,
  HttpExchangeView,
  RawBytesViewer,
  httpFramesByTransaction,
  type HttpView,
} from '@/investigation';
import { useNowTicking } from '@/app/time';
import { labWorkerText } from '@/domain/lab';
import { withheldText } from '@/domain/withheld';
import { formatBytes, fromBase64 } from '@/lib/bytes';
import { formatInt, formatTimestamp, truncateMiddle } from '@/lib/format';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { useLabPresence, useSessionLabEvidence, useSessionReplay } from '../data';
import type { TxView } from './model';
import styles from './session.module.css';

export const COMPARISON_LABEL: Record<LabComparison, string> = {
  identical: 'Identical',
  different: 'Different',
  no_answer: 'No answer',
  misbehaved: 'Misbehaved',
  error: 'Replay error',
};

const COMPARISON_TONE: Record<LabComparison, BadgeTone> = {
  identical: 'success',
  different: 'warning',
  no_answer: 'neutral',
  misbehaved: 'danger',
  error: 'neutral',
};

const REPLAY_LABEL: Record<LabReplayStatus, string> = {
  queued: 'Waiting for the lab',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
};

const REPLAY_TONE: Record<LabReplayStatus, BadgeTone> = {
  queued: 'neutral',
  running: 'info',
  completed: 'success',
  failed: 'danger',
};

type RefView = 'compare' | 'http' | 'bytes';

const REF_VIEW_LABEL: Record<RefView, string> = {
  compare: 'Compare with the decoy',
  http: 'HTTP',
  bytes: 'Bytes',
};

function ComparisonBadge({ value }: { value: LabComparison | null | undefined }) {
  // Absent: the decoy's answer was not kept, so nothing was compared.
  if (!value) return <span className={styles.txMeta}>Not compared</span>;
  return <Badge tone={COMPARISON_TONE[value]}>{COMPARISON_LABEL[value]}</Badge>;
}

/** A transaction of the session, as a button to its place in the timeline. */
function TxLink({
  id,
  bySeq,
  onShow,
}: {
  id: string;
  bySeq: ReadonlyMap<string, TxView>;
  onShow: (id: string) => void;
}) {
  const tx = bySeq.get(id);
  return (
    <Button size="sm" variant="ghost" onClick={() => onShow(id)} title={tx?.summary ?? id}>
      {tx ? `#${tx.seq}` : truncateMiddle(id, 16)}
    </Button>
  );
}

function Replay({
  r,
  bySeq,
  onShow,
}: {
  r: LabReplayResult;
  bySeq: ReadonlyMap<string, TxView>;
  onShow: (id: string) => void;
}) {
  const txs = r.transactions ?? [];
  return (
    <section className={styles.panel} aria-label={`Lab replay ${r.id}`}>
      <div className={styles.txHead}>
        <h4 className={styles.txTitle}>
          <span className={styles.mono}>{r.id}</span>
        </h4>
        <Badge tone={REPLAY_TONE[r.status]}>{REPLAY_LABEL[r.status]}</Badge>
        {r.reference_misbehaved && <Badge tone="danger">A reference misbehaved</Badge>}
      </div>
      {r.reference_misbehaved && (
        <Banner tone="danger" label="Candidate unknown flaw">
          A reference system behaved abnormally on this replay (crash, hang, error page, reset): a
          candidate unknown flaw (workflow W7). The novelty queue and the disclosure builder take it
          from here.
        </Banner>
      )}
      <KeyValues
        label="Replay"
        items={[
          [
            'Requested',
            r.requested_at
              ? `${formatTimestamp(r.requested_at)}${r.requested_by ? ` by ${r.requested_by}` : ''}`
              : (r.requested_by ?? '—'),
          ],
          ['Started', r.started_at ? formatTimestamp(r.started_at) : '—'],
          ['Finished', r.completed_at ? formatTimestamp(r.completed_at) : '—'],
          [
            'References',
            (r.references ?? []).length === 0 ? (
              '—'
            ) : (
              <span className={styles.chips}>
                {(r.references ?? []).map((ref) => (
                  <span key={ref} className={styles.mono}>
                    {ref}
                  </span>
                ))}
              </span>
            ),
          ],
          ...(r.detail ? [['Lab report', r.detail] as const] : []),
          ...(r.worker ? [['Worker', r.worker.name] as const] : []),
          ...(r.provenance
            ? [
                [
                  'Measured against',
                  <span>
                    <span className={styles.mono}>{r.provenance.reference}</span>, image{' '}
                    <span className={styles.mono}>{r.provenance.image_digest}</span>
                  </span>,
                ] as const,
              ]
            : []),
        ]}
      />
      {txs.some((t) => !t.comparison) && (
        <p className={styles.txMeta}>
          “Not compared”: the decoy’s answer to that request was not kept.
        </p>
      )}
      {txs.length > 0 && (
        <table className={styles.table} aria-label={`Comparisons of replay ${r.id}`}>
          <thead>
            <tr>
              <th scope="col">Transaction</th>
              <th scope="col">Reference</th>
              <th scope="col">Outcome</th>
              <th scope="col">Note</th>
              <th scope="col">Reference response</th>
            </tr>
          </thead>
          <tbody>
            {txs.map((t) => (
              <tr key={`${t.transaction}:${t.reference}`}>
                <td>
                  <TxLink id={t.transaction} bySeq={bySeq} onShow={onShow} />
                </td>
                <td className={styles.mono}>{t.reference}</td>
                <td>
                  <ComparisonBadge value={t.comparison} />
                </td>
                <td>{t.detail ?? '—'}</td>
                <td className={styles.mono} title={t.reference_response_sha256 ?? undefined}>
                  {t.reference_response_sha256
                    ? truncateMiddle(t.reference_response_sha256, 20)
                    : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

/** One reference response: what it is, and its bytes as data (never rendered). */
function ReferenceDetail({
  r,
  decoyResponse,
  decoyRequest,
  http,
  replayPending,
}: {
  r: ReferenceResponse;
  decoyResponse: Uint8Array | null;
  decoyRequest: Uint8Array | null;
  http: boolean;
  replayPending: boolean;
}) {
  const bytes = useMemo(() => fromBase64(r.data_b64), [r.data_b64]);
  const views: RefView[] = [
    ...(decoyResponse ? (['compare'] as const) : []),
    ...(http ? (['http'] as const) : []),
    'bytes',
  ];
  const [viewParam, setView] = useSearchParamState('refview', '');
  const [httpView, setHttpView] = useSearchParamState('view', 'decoded');
  const view: RefView = views.find((v) => v === viewParam) ?? views[0] ?? 'bytes';
  return (
    <section className={styles.panel} aria-label={`Reference response of ${r.reference}`}>
      <KeyValues
        label="Reference response"
        items={[
          ['Reference', <span className={styles.mono}>{r.reference}</span>],
          ['Comparison', <ComparisonBadge value={r.comparison} />],
          ['Patched', r.patched === true ? 'Yes' : r.patched === false ? 'No' : 'Unknown'],
          ['Captured', formatTimestamp(r.captured_at)],
          ['Length', `${formatBytes(r.length)}${r.truncated ? ' (first part shown)' : ''}`],
          ['Media type', <span className={styles.mono}>{r.media_type}</span>],
          [
            'SHA-256',
            <span className={styles.chips}>
              <span className={styles.mono}>{r.sha256}</span>
              <CopyButton value={r.sha256} label="Copy the digest of the reference response" />
            </span>,
          ],
          [
            'Decoy response',
            r.decoy_response_sha256 ? (
              <span className={styles.mono}>{r.decoy_response_sha256}</span>
            ) : (
              '—'
            ),
          ],
          ...(r.lab_replay
            ? [['Replay', <span className={styles.mono}>{r.lab_replay}</span>] as const]
            : []),
        ]}
      />
      {(r.differences ?? []).length > 0 && (
        <div>
          <h4 className={styles.txTitle}>Where they differ</h4>
          <ul className={styles.reasons} aria-label="Differences">
            {(r.differences ?? []).map((d, i) => (
              <li key={i} className={styles.mono}>
                {d}
              </li>
            ))}
          </ul>
        </div>
      )}
      {r.truncated && (
        <p className={styles.txMeta} role="note">
          Only the first part of the response is served (64 KiB at most).
        </p>
      )}
      {r.withheld ? (
        <p className={styles.txMeta} role="note">
          {withheldText(r.withheld)}
        </p>
      ) : !bytes ? (
        <p className={styles.txMeta}>The reference bytes could not be decoded.</p>
      ) : (
        <>
          <div className={styles.toolbar}>
            <ButtonGroup label="Reference view">
              {views.map((v) => (
                <Button
                  key={v}
                  size="sm"
                  pressed={view === v}
                  onClick={() => setView(v === views[0] ? '' : v)}
                >
                  {REF_VIEW_LABEL[v]}
                </Button>
              ))}
            </ButtonGroup>
            {!decoyResponse && (
              <span className={styles.txMeta}>
                {replayPending
                  ? 'Loading the decoy’s answer…'
                  : 'The decoy’s answer to this request is not in the replay: no comparison.'}
              </span>
            )}
          </div>
          {view === 'compare' && decoyResponse ? (
            <ByteDiffViewer
              reference={bytes}
              decoy={decoyResponse}
              referenceLabel={`Reference ${r.reference}`}
              decoyLabel="Decoy"
              height={360}
            />
          ) : view === 'http' ? (
            <HttpExchangeView
              request={decoyRequest}
              response={bytes}
              view={httpView === 'raw' ? 'raw' : 'decoded'}
              onViewChange={(v: HttpView) => setHttpView(v)}
              requestMeta={<span className={styles.txMeta}>as the attacker sent it</span>}
              responseMeta={<span className={styles.txMeta}>from the reference {r.reference}</span>}
            />
          ) : (
            <RawBytesViewer bytes={bytes} label="Reference response bytes" height={320} />
          )}
        </>
      )}
    </section>
  );
}

const refKey = (r: ReferenceResponse) => `${r.transaction}:${r.reference}:${r.sha256}`;

/**
 * Lab evidence of the session (`getSessionLabEvidence`, docs/05 §2.3, W7): each lab replay
 * (`replay_in_lab`) with its per-transaction comparisons, and what the reference systems
 * answered to the same requests. Reference bytes arrive base64-encoded: they are decoded as data
 * and shown in the byte, HTTP and diff viewers, never rendered, opened or saved. The selected
 * reference response and its view are in the URL (`ref`, `refview`).
 */
export function LabTab({
  detail,
  transactions,
  onShowTransaction,
}: {
  detail: SessionDetail;
  transactions: readonly TxView[];
  onShowTransaction: (id: string) => void;
}) {
  const q = useSessionLabEvidence(detail.id);
  const presence = useLabPresence();
  const now = useNowTicking();
  const [refParam] = useSearchParamState('ref', '');
  const setParams = useSetSearchParams();
  const bySeq = useMemo(() => new Map(transactions.map((t) => [t.id, t])), [transactions]);
  const references = useMemo(() => q.data?.references ?? [], [q.data]);
  const http = useMemo(
    () => references.some((r) => bySeq.get(r.transaction)?.dataset === 'rshoney.http'),
    [references, bySeq],
  );
  const replay = useSessionReplay(detail.id, 'http', http);
  const pairs = useMemo(() => httpFramesByTransaction(replay.data?.frames ?? []), [replay.data]);

  if (q.isPending)
    return (
      <div className={styles.panel} aria-busy="true" aria-label="Loading lab evidence">
        <Skeleton height={120} block />
        <SkeletonText lines={6} lineHeight={16} />
      </div>
    );
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;

  const lab = q.data;
  const selected = references.find((r) => refKey(r) === refParam) ?? references[0] ?? null;
  const pair = selected ? pairs.get(selected.transaction) : undefined;
  const misbehaved = lab.replays.some((r) => r.reference_misbehaved);

  return (
    <div className={styles.panel}>
      {misbehaved && (
        <Banner tone="danger" label="A reference misbehaved">
          A reference system misbehaved on a replay of this session: a candidate unknown flaw.
        </Banner>
      )}
      <Card
        title="Lab replays"
        subtitle="Newest first: results the lab recorded, then requests still queued"
      >
        {presence.data && (
          <p className={styles.txMeta} role="note" aria-label="Lab worker">
            {labWorkerText(presence.data, now)}
          </p>
        )}
        {lab.replays.length === 0 ? (
          <EmptyState
            compact
            title="No lab replay for this session"
            description="Replay in lab (among the session actions) sends its requests to the patched and unpatched reference systems."
          />
        ) : (
          <div className={styles.panel}>
            {lab.replays.map((r) => (
              <Replay key={r.id} r={r} bySeq={bySeq} onShow={onShowTransaction} />
            ))}
          </div>
        )}
      </Card>
      <Card
        title="Reference responses"
        subtitle="What the reference systems answered to this session's requests, as data"
      >
        {references.length === 0 ? (
          <EmptyState
            compact
            title="No reference response"
            description="The lab has not replayed this session's requests against a reference system."
          />
        ) : (
          <div className={styles.panel}>
            <table className={styles.table} aria-label="Reference responses">
              <thead>
                <tr>
                  <th scope="col">Transaction</th>
                  <th scope="col">Reference</th>
                  <th scope="col">Comparison</th>
                  <th scope="col">Length</th>
                  <th scope="col">Captured (UTC)</th>
                  <th scope="col">
                    <span className="visually-hidden">Select</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {references.map((r) => {
                  const key = refKey(r);
                  const current = selected !== null && refKey(selected) === key;
                  return (
                    <tr key={key} aria-current={current ? 'true' : undefined}>
                      <td>
                        <TxLink id={r.transaction} bySeq={bySeq} onShow={onShowTransaction} />
                      </td>
                      <td className={styles.mono}>{r.reference}</td>
                      <td>
                        <ComparisonBadge value={r.comparison} />
                      </td>
                      <td className="num">
                        {formatBytes(r.length)}
                        {r.truncated ? ' (cut)' : ''}
                      </td>
                      <td className="num">{formatTimestamp(r.captured_at)}</td>
                      <td>
                        <Button
                          size="sm"
                          variant={current ? 'secondary' : 'ghost'}
                          pressed={current}
                          onClick={() => setParams({ ref: key, refview: null })}
                          aria-label={`Show the response of ${r.reference} to transaction ${bySeq.get(r.transaction)?.seq ?? r.transaction}`}
                        >
                          Show
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {lab.references_truncated && (
              <p className={styles.txMeta}>
                More reference responses exist than listed (200 at most, 4 MiB per answer).
              </p>
            )}
            {selected && (
              <ReferenceDetail
                key={refKey(selected)}
                r={selected}
                decoyResponse={pair?.response ?? null}
                decoyRequest={pair?.request ?? null}
                http={http && bySeq.get(selected.transaction)?.dataset === 'rshoney.http'}
                replayPending={http && replay.isPending}
              />
            )}
          </div>
        )}
      </Card>
      <p className={styles.txMeta}>
        {formatInt(lab.references.length)} reference responses · {formatInt(lab.replays.length)}{' '}
        replays. Every read of this tab is audited.
      </p>
    </div>
  );
}
