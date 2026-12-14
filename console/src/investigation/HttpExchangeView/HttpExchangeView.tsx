import { Binary } from 'lucide-react';
import { useId, useMemo, useState, type ReactNode } from 'react';
import { Badge, Button, ButtonGroup, IconButton } from '@/components';
import { decodeUtf8, formatBytes, looksBinary } from '@/lib/bytes';
import {
  decodeChunked,
  headerValue,
  parseHttpMessage,
  type ByteSpan,
  type ParsedHttpMessage,
} from '@/lib/http';
import { JsonTree } from '../JsonTree';
import { RawBytesViewer, type ByteRange, type ByteSelection } from '../RawBytesViewer';
import styles from './HttpExchangeView.module.css';

export type HttpView = 'decoded' | 'raw';

export interface HttpExchangeViewProps {
  request?: Uint8Array | null;
  response?: Uint8Array | null;
  /** Controlled view (e.g. synced to the URL). */
  view?: HttpView;
  onViewChange?: (view: HttpView) => void;
  /** Extra content beside the response title (response source, fidelity badges). */
  responseMeta?: ReactNode;
  requestMeta?: ReactNode;
  /** Prefix for downloaded file names. */
  fileNamePrefix?: string;
}

/** Bodies above this size are not decoded as text or JSON; they open in the byte viewer. */
const MAX_DECODE_BYTES = 2 * 1024 * 1024;
const MAX_TEXT_CHARS = 64 * 1024;

interface DecodedBody {
  bytes: Uint8Array;
  chunked: 'no' | 'complete' | 'incomplete';
  contentType: string;
  encoding: string | undefined;
}

function decodeBody(raw: Uint8Array, msg: ParsedHttpMessage): DecodedBody {
  const body = raw.subarray(msg.body.start, msg.body.end);
  const te = headerValue(msg, 'transfer-encoding')?.toLowerCase() ?? '';
  const contentType = (headerValue(msg, 'content-type') ?? '').toLowerCase();
  const encoding = headerValue(msg, 'content-encoding');
  if (te.includes('chunked')) {
    const decoded = decodeChunked(body, MAX_DECODE_BYTES * 8);
    return {
      bytes: decoded.data,
      chunked: decoded.complete ? 'complete' : 'incomplete',
      contentType,
      encoding,
    };
  }
  return { bytes: body, chunked: 'no', contentType, encoding };
}

function BodyView({
  body,
  label,
  onShowBytes,
}: {
  body: DecodedBody;
  label: string;
  onShowBytes: () => void;
}) {
  const { bytes, contentType, encoding } = body;
  const compressed = encoding !== undefined && encoding.toLowerCase() !== 'identity';
  const parsedJson = useMemo(() => {
    if (compressed || bytes.length === 0 || bytes.length > MAX_DECODE_BYTES) return undefined;
    if (!contentType.includes('json')) return undefined;
    try {
      return { value: JSON.parse(decodeUtf8(bytes)) as unknown };
    } catch {
      return undefined;
    }
  }, [bytes, contentType, compressed]);

  if (bytes.length === 0) return <p className={styles.note}>No body.</p>;
  if (parsedJson) return <JsonTree value={parsedJson.value} label={`${label} (JSON)`} />;
  if (compressed || looksBinary(bytes) || bytes.length > MAX_DECODE_BYTES) {
    return <RawBytesViewer bytes={bytes} label={label} height={280} />;
  }
  const text = decodeUtf8(bytes.subarray(0, MAX_TEXT_CHARS * 4));
  const clipped = text.length > MAX_TEXT_CHARS || bytes.length > MAX_TEXT_CHARS * 4;
  return (
    <>
      <pre className={styles.text} tabIndex={0} role="region" aria-label={label}>
        {clipped ? text.slice(0, MAX_TEXT_CHARS) : text}
      </pre>
      {clipped && (
        <p className={styles.note}>
          Showing the first {MAX_TEXT_CHARS.toLocaleString('en-GB')} characters.{' '}
          <Button size="sm" variant="ghost" onClick={onShowBytes}>
            Open all bytes
          </Button>
        </p>
      )}
    </>
  );
}

export interface HttpMessageViewProps {
  bytes: Uint8Array;
  title: string;
  view: HttpView;
  onViewChange: (view: HttpView) => void;
  meta?: ReactNode;
  fileName?: string;
}

/** One HTTP/1.x message: start line, headers in wire order with exact casing, anomalies and body. */
export function HttpMessageView({
  bytes,
  title,
  view,
  onViewChange,
  meta,
  fileName,
}: HttpMessageViewProps) {
  const headingId = useId();
  const msg = useMemo(() => parseHttpMessage(bytes), [bytes]);
  const body = useMemo(() => decodeBody(bytes, msg), [bytes, msg]);
  const [selection, setSelection] = useState<ByteSelection | null>(null);
  const showBytes = (span: ByteSpan) => {
    setSelection(span.end > span.start ? { start: span.start, end: span.end } : null);
    onViewChange('raw');
  };
  const highlights: ByteRange[] = useMemo(() => {
    const h: ByteRange[] = [{ ...msg.startLine.span, tone: 'info', label: 'start line' }];
    if (msg.body.end > msg.body.start) h.push({ ...msg.body, tone: 'accent', label: 'body' });
    return h;
  }, [msg]);
  const unparsed = msg.kind === 'unknown';

  return (
    <section className={styles.message} aria-labelledby={headingId}>
      <div className={styles.messageHead}>
        <h3 id={headingId} className={styles.messageTitle}>
          {title}
        </h3>
        <span
          className="num"
          style={{ color: 'var(--color-text-muted)', fontSize: 'var(--text-sm)' }}
        >
          {formatBytes(bytes.length)}
        </span>
        {meta}
        {msg.anomalies.length > 0 && (
          <Badge tone="warning" title={msg.anomalies.join('\n')}>
            {msg.anomalies.length} {msg.anomalies.length === 1 ? 'anomaly' : 'anomalies'}
          </Badge>
        )}
      </div>
      {view === 'raw' || unparsed ? (
        <>
          {unparsed && view === 'decoded' && (
            <p className={styles.note}>Not parseable as HTTP/1.x; showing raw bytes.</p>
          )}
          <RawBytesViewer
            bytes={bytes}
            label={`${title} bytes`}
            highlights={highlights}
            selection={selection}
            onSelectionChange={setSelection}
            fileName={fileName}
            defaultMode="hex"
          />
        </>
      ) : (
        <>
          <div className={styles.startLine}>{msg.startLine.text || '(empty)'}</div>
          {msg.anomalies.length > 0 && (
            <ul className={styles.anomalies} aria-label={`${title} anomalies`}>
              {msg.anomalies.map((a) => (
                <li key={a}>{a}</li>
              ))}
            </ul>
          )}
          {msg.headers.length > 0 && (
            <table className={styles.headers} aria-label={`${title} headers, in wire order`}>
              <colgroup>
                <col className={styles.colIdx} />
                <col className={styles.colName} />
                <col />
                <col className={styles.colAct} />
              </colgroup>
              <thead>
                <tr>
                  <th scope="col">#</th>
                  <th scope="col">Name</th>
                  <th scope="col">Value</th>
                  <th scope="col">
                    <span className="visually-hidden">Bytes</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {msg.headers.map((h) => (
                  <tr key={h.index}>
                    <td className={styles.idx}>{h.index + 1}</td>
                    <td className={styles.name}>{h.name}</td>
                    <td>
                      {h.value}
                      {h.folded && (
                        <>
                          {' '}
                          <Badge tone="warning">folded</Badge>
                        </>
                      )}
                    </td>
                    <td>
                      <IconButton
                        size="sm"
                        variant="ghost"
                        label={`Show bytes of header ${h.index + 1} (${h.name})`}
                        icon={<Binary size={13} />}
                        onClick={() => showBytes(h.span)}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className={styles.bodyHead}>
            <strong>Body</strong>
            <span className="num">{formatBytes(body.bytes.length)}</span>
            {body.contentType && <Badge>{body.contentType.split(';')[0]}</Badge>}
            {body.chunked !== 'no' && (
              <Badge tone={body.chunked === 'complete' ? 'info' : 'warning'}>
                {body.chunked === 'complete' ? 'chunked, decoded' : 'chunked, incomplete'}
              </Badge>
            )}
            {body.encoding && body.encoding.toLowerCase() !== 'identity' && (
              <Badge tone="info" title="Compressed bodies are shown as captured bytes">
                {body.encoding}
              </Badge>
            )}
            {msg.body.end > msg.body.start && (
              <Button size="sm" variant="ghost" onClick={() => showBytes(msg.body)}>
                Show body bytes
              </Button>
            )}
          </div>
          <BodyView body={body} label={`${title} body`} onShowBytes={() => showBytes(msg.body)} />
        </>
      )}
    </section>
  );
}

/**
 * An HTTP request and its response. The decoded view lists headers in wire order with their exact
 * casing, flags protocol anomalies and decodes JSON, text and chunked bodies; the raw view shows
 * the captured bytes, and every header has a one-click jump to its exact bytes.
 */
export function HttpExchangeView({
  request,
  response,
  view: controlled,
  onViewChange,
  responseMeta,
  requestMeta,
  fileNamePrefix = 'exchange',
}: HttpExchangeViewProps) {
  const [local, setLocal] = useState<HttpView>('decoded');
  const view = controlled ?? local;
  const setView = (v: HttpView) => {
    setLocal(v);
    onViewChange?.(v);
  };
  return (
    <div className={styles.root}>
      <div className={styles.bar}>
        <ButtonGroup label="HTTP view">
          <Button size="sm" pressed={view === 'decoded'} onClick={() => setView('decoded')}>
            Decoded
          </Button>
          <Button size="sm" pressed={view === 'raw'} onClick={() => setView('raw')}>
            Raw bytes
          </Button>
        </ButtonGroup>
        <span className={styles.spacer} />
      </div>
      {request ? (
        <HttpMessageView
          bytes={request}
          title="Request"
          view={view}
          onViewChange={setView}
          meta={requestMeta}
          fileName={`${fileNamePrefix}-request.bin`}
        />
      ) : (
        <p className={styles.note}>No request captured.</p>
      )}
      {response ? (
        <HttpMessageView
          bytes={response}
          title="Response"
          view={view}
          onViewChange={setView}
          meta={responseMeta}
          fileName={`${fileNamePrefix}-response.bin`}
        />
      ) : (
        <p className={styles.note}>No response sent (connection closed or timed out).</p>
      )}
    </div>
  );
}
