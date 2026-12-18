/**
 * Lenient HTTP/1.x message parser for display. Input is raw attacker-controlled bytes: it never
 * throws, keeps headers in wire order with their exact casing, records byte ranges so every decoded
 * element links back to the exact bytes, and reports anomalies instead of normalising them away.
 */

import { latin1 } from './bytes';

export interface ByteSpan {
  /** Inclusive start offset. */
  start: number;
  /** Exclusive end offset. */
  end: number;
}

export interface ParsedHeader {
  /** Position in wire order, starting at 0. */
  index: number;
  name: string;
  value: string;
  /** The whole header line, without its line ending (continuation lines included). */
  span: ByteSpan;
  /** True when the header was continued with obsolete line folding. */
  folded: boolean;
}

export interface ParsedHttpMessage {
  kind: 'request' | 'response' | 'unknown';
  startLine: { text: string; span: ByteSpan };
  method?: string;
  target?: string;
  version?: string;
  statusCode?: number;
  reason?: string;
  headers: ParsedHeader[];
  /** Span of the header section terminator (empty line), if found. */
  headerEnd: ByteSpan | null;
  body: ByteSpan;
  lineEnding: 'crlf' | 'lf' | 'mixed' | 'none';
  anomalies: string[];
}

export interface HttpParseLimits {
  /** Maximum bytes scanned for the header section. */
  maxHeaderBytes: number;
  maxHeaders: number;
}

export const DEFAULT_HTTP_LIMITS: HttpParseLimits = {
  maxHeaderBytes: 256 * 1024,
  maxHeaders: 1000,
};

interface Line {
  start: number;
  /** End of content, before the line terminator. */
  end: number;
  /** End including the terminator. */
  next: number;
  crlf: boolean;
  terminated: boolean;
}

function readLine(bytes: Uint8Array, from: number, limit: number): Line {
  let i = from;
  while (i < limit && bytes[i] !== 0x0a) i++;
  if (i >= limit) return { start: from, end: limit, next: limit, crlf: false, terminated: false };
  const crlf = i > from && bytes[i - 1] === 0x0d;
  return { start: from, end: crlf ? i - 1 : i, next: i + 1, crlf, terminated: true };
}

const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function hasControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c < 0x20 && c !== 0x09) || c === 0x7f) return true;
  }
  return false;
}

export function parseHttpMessage(
  bytes: Uint8Array,
  limits: HttpParseLimits = DEFAULT_HTTP_LIMITS,
): ParsedHttpMessage {
  const anomalies: string[] = [];
  const scanLimit = Math.min(bytes.length, limits.maxHeaderBytes);
  let sawCrlf = false;
  let sawLf = false;

  const first = readLine(bytes, 0, scanLimit);
  const startText = latin1(bytes, first.start, first.end);
  const msg: ParsedHttpMessage = {
    kind: 'unknown',
    startLine: { text: startText, span: { start: first.start, end: first.end } },
    headers: [],
    headerEnd: null,
    body: { start: bytes.length, end: bytes.length },
    lineEnding: 'none',
    anomalies,
  };
  if (first.terminated) {
    if (first.crlf) sawCrlf = true;
    else sawLf = true;
  }

  const parts = startText.split(' ');
  if (/^HTTP\/\d(\.\d)?$/.test(parts[0] ?? '')) {
    msg.kind = 'response';
    msg.version = parts[0];
    const code = Number(parts[1]);
    if (parts[1] !== undefined && /^\d{3}$/.test(parts[1]) && Number.isFinite(code))
      msg.statusCode = code;
    else anomalies.push('Status line has no three-digit status code');
    msg.reason = parts.slice(2).join(' ');
  } else if (parts.length >= 2 && TOKEN.test(parts[0] ?? '')) {
    msg.kind = 'request';
    msg.method = parts[0];
    msg.target = parts[1];
    msg.version = parts[2];
    if (parts.length !== 3)
      anomalies.push(`Request line has ${parts.length} space-separated parts (expected 3)`);
    else if (!/^HTTP\/\d(\.\d)?$/.test(parts[2] ?? ''))
      anomalies.push('Request line has an unusual protocol version');
  } else {
    anomalies.push('First line is not an HTTP request or status line');
  }
  if (hasControlChars(startText)) anomalies.push('Control characters in the start line');

  if (!first.terminated) {
    if (bytes.length > scanLimit)
      anomalies.push(`No line ending within the first ${scanLimit} bytes`);
    msg.lineEnding = 'none';
    msg.body = { start: bytes.length, end: bytes.length };
    return msg;
  }

  let pos = first.next;
  let ended = false;
  const seen = new Map<string, number>();
  while (pos < scanLimit) {
    const line = readLine(bytes, pos, scanLimit);
    if (line.terminated) {
      if (line.crlf) sawCrlf = true;
      else sawLf = true;
    }
    if (line.end === line.start && line.terminated) {
      msg.headerEnd = { start: line.start, end: line.next };
      pos = line.next;
      ended = true;
      break;
    }
    if (!line.terminated) {
      pos = line.end;
      break;
    }
    const firstByte = bytes[line.start];
    const isFold = firstByte === 0x20 || firstByte === 0x09;
    const previous = msg.headers[msg.headers.length - 1];
    if (isFold && previous) {
      previous.value += ' ' + latin1(bytes, line.start, line.end).trim();
      previous.span = { start: previous.span.start, end: line.end };
      previous.folded = true;
      if (!anomalies.includes('Obsolete line folding')) anomalies.push('Obsolete line folding');
      pos = line.next;
      continue;
    }
    if (msg.headers.length >= limits.maxHeaders) {
      anomalies.push(`More than ${limits.maxHeaders} header lines; the rest are not decoded`);
      pos = line.next;
      continue;
    }
    const text = latin1(bytes, line.start, line.end);
    const colon = text.indexOf(':');
    let name: string;
    let value: string;
    if (colon < 0) {
      anomalies.push(`Header line ${msg.headers.length + 1} has no colon`);
      name = '';
      value = text;
    } else {
      name = text.slice(0, colon);
      value = text.slice(colon + 1).replace(/^[ \t]+|[ \t]+$/g, '');
      if (!TOKEN.test(name)) {
        anomalies.push(
          name.length === 0
            ? `Header line ${msg.headers.length + 1} has an empty name`
            : `Header name "${name.slice(0, 40)}" contains characters not allowed in a token`,
        );
      }
    }
    const key = name.toLowerCase();
    if (key) seen.set(key, (seen.get(key) ?? 0) + 1);
    msg.headers.push({
      index: msg.headers.length,
      name,
      value,
      span: { start: line.start, end: line.end },
      folded: false,
    });
    pos = line.next;
  }

  if (!ended) {
    anomalies.push(
      bytes.length > scanLimit
        ? `No end of headers within the first ${scanLimit} bytes`
        : 'Header section is not terminated by an empty line',
    );
  }
  msg.body = ended ? { start: pos, end: bytes.length } : { start: bytes.length, end: bytes.length };
  msg.lineEnding = sawCrlf && sawLf ? 'mixed' : sawCrlf ? 'crlf' : sawLf ? 'lf' : 'none';
  if (msg.lineEnding === 'mixed') anomalies.push('Mixed CRLF and bare LF line endings');
  else if (msg.lineEnding === 'lf') anomalies.push('Bare LF line endings');

  for (const [key, count] of seen) {
    if (count > 1 && (key === 'host' || key === 'content-length' || key === 'transfer-encoding')) {
      anomalies.push(`Duplicate ${key} header (${count}×)`);
    }
  }
  if (msg.kind === 'request' && msg.version === 'HTTP/1.1' && !seen.has('host')) {
    anomalies.push('HTTP/1.1 request without a Host header');
  }
  if (seen.has('content-length') && seen.has('transfer-encoding')) {
    anomalies.push('Both Content-Length and Transfer-Encoding present');
  }
  const cl = headerValue(msg, 'content-length');
  if (cl !== undefined) {
    const n = Number(cl);
    const bodyLength = msg.body.end - msg.body.start;
    if (!/^\d+$/.test(cl.trim()))
      anomalies.push(`Content-Length "${cl.slice(0, 40)}" is not a number`);
    else if (n !== bodyLength && !seen.has('transfer-encoding')) {
      anomalies.push(`Content-Length is ${n} but ${bodyLength} body bytes were captured`);
    }
  }
  return msg;
}

/** First value of a header, case-insensitive. */
export function headerValue(msg: ParsedHttpMessage, name: string): string | undefined {
  const key = name.toLowerCase();
  return msg.headers.find((h) => h.name.toLowerCase() === key)?.value;
}

/**
 * Decodes a chunked transfer-encoded body. Bounded: stops at the first malformed chunk and returns
 * what was decoded so far, with `complete: false`.
 */
export function decodeChunked(
  body: Uint8Array,
  maxOutput = 64 * 1024 * 1024,
): { data: Uint8Array; complete: boolean } {
  const chunks: Uint8Array[] = [];
  let total = 0;
  let pos = 0;
  while (pos < body.length) {
    const line = readLine(body, pos, Math.min(body.length, pos + 1024));
    if (!line.terminated) return { data: join(chunks, total), complete: false };
    const sizeText = latin1(body, line.start, line.end).split(';')[0]?.trim() ?? '';
    if (!/^[0-9a-fA-F]{1,8}$/.test(sizeText)) return { data: join(chunks, total), complete: false };
    const size = parseInt(sizeText, 16);
    pos = line.next;
    if (size === 0) return { data: join(chunks, total), complete: true };
    if (pos + size > body.length || total + size > maxOutput) {
      chunks.push(body.subarray(pos, Math.min(body.length, pos + size)));
      total += Math.min(body.length, pos + size) - pos;
      return { data: join(chunks, total), complete: false };
    }
    chunks.push(body.subarray(pos, pos + size));
    total += size;
    pos += size;
    if (body[pos] === 0x0d) pos++;
    if (body[pos] === 0x0a) pos++;
  }
  return { data: join(chunks, total), complete: false };
}

function join(chunks: Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}
