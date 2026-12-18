/**
 * Content-coding decoders for HTTP bodies shown in the console (gzip, deflate, and brotli where
 * the browser offers it), through the platform's `DecompressionStream`: no library, nothing
 * evaluated. Input is attacker-controlled: the output is bounded (`maxBytes`, against
 * decompression bombs), a corrupt or truncated stream keeps what was decoded before the error,
 * and the captured bytes are never replaced (callers keep them reachable).
 */

/** Codings this module understands, as they appear in `Content-Encoding`. */
export type ContentCoding = 'gzip' | 'deflate' | 'br';

/** Largest decoded body kept, in bytes (the viewers decode at most this much). */
export const MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024;

export type DecompressOutcome =
  /** Every coding was undone and the stream ended cleanly. */
  | 'complete'
  /** Output reached `maxBytes`: what is shown is the start of the body. */
  | 'truncated'
  /** The stream was corrupt or ended early: what is shown is what decoded before the error. */
  | 'corrupt';

export interface Decompressed {
  bytes: Uint8Array;
  outcome: DecompressOutcome;
  /** Codings undone, in the order they were undone (the reverse of the header's order). */
  codings: ContentCoding[];
  /** Why it stopped early, when it did. */
  detail?: string;
}

export type DecompressResult =
  | { ok: true; value: Decompressed }
  /** Nothing could be decoded: an unknown coding, or no decoder in this browser. */
  | { ok: false; reason: string };

/**
 * The codings of a `Content-Encoding` value, in the order they were applied, or null when one is
 * not supported here. `identity` is ignored; `x-gzip` is `gzip`.
 */
export function parseContentEncoding(value: string | undefined | null): ContentCoding[] | null {
  if (!value) return [];
  const out: ContentCoding[] = [];
  for (const raw of value.split(',')) {
    const c = raw.trim().toLowerCase();
    if (c === '' || c === 'identity') continue;
    if (c === 'gzip' || c === 'x-gzip') out.push('gzip');
    else if (c === 'deflate') out.push('deflate');
    else if (c === 'br') out.push('br');
    else return null;
    if (out.length > 4) return null;
  }
  return out;
}

type StreamFormat = 'gzip' | 'deflate' | 'deflate-raw' | 'brotli';

/** Whether this browser can decode a format (brotli is not in every engine). */
export function supportsFormat(format: StreamFormat): boolean {
  if (typeof DecompressionStream === 'undefined') return false;
  try {
    new DecompressionStream(format as CompressionFormat);
    return true;
  } catch {
    return false;
  }
}

/** Whether this browser decodes brotli (`Content-Encoding: br`). */
export function supportsBrotli(): boolean {
  return supportsFormat('brotli');
}

/** Runs one decoder over `input`, stopping at `maxBytes`. */
async function inflate(
  input: Uint8Array,
  format: StreamFormat,
  maxBytes: number,
): Promise<{ bytes: Uint8Array; outcome: DecompressOutcome; detail?: string }> {
  const stream = new DecompressionStream(format as CompressionFormat);
  const writer = stream.writable.getWriter();
  const reader = stream.readable.getReader();
  // Written in the background: a write error surfaces through the reader too.
  const written = writer
    .write(input as Uint8Array<ArrayBuffer>)
    .then(() => writer.close())
    .catch(() => undefined);
  const chunks: Uint8Array[] = [];
  let size = 0;
  let outcome: DecompressOutcome = 'complete';
  let detail: string | undefined;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const room = maxBytes - size;
      if (value.length >= room) {
        if (room > 0) chunks.push(value.subarray(0, room));
        size += Math.max(0, room);
        outcome = 'truncated';
        detail = `stopped at ${maxBytes} bytes`;
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(value);
      size += value.length;
    }
  } catch (err) {
    outcome = 'corrupt';
    detail = err instanceof Error ? err.message.slice(0, 200) : 'the stream is corrupt';
  }
  await written;
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    bytes.set(c, at);
    at += c.length;
  }
  return { bytes, outcome, ...(detail ? { detail } : {}) };
}

/** `deflate` is zlib-wrapped by the standard, raw by some servers: the header byte tells. */
function deflateFormat(input: Uint8Array): StreamFormat {
  const cmf = input[0];
  const flg = input[1];
  if (cmf === undefined || flg === undefined) return 'deflate';
  const zlib = (cmf & 0x0f) === 8 && cmf >> 4 <= 7 && ((cmf << 8) | flg) % 31 === 0;
  return zlib ? 'deflate' : 'deflate-raw';
}

/**
 * Undoes the content codings of a body, last applied first, keeping at most `maxBytes`. Never
 * throws: a coding this browser cannot decode gives `{ ok: false }`.
 */
export async function decompressBody(
  body: Uint8Array,
  codings: readonly ContentCoding[],
  maxBytes = MAX_DECOMPRESSED_BYTES,
): Promise<DecompressResult> {
  if (codings.length === 0)
    return { ok: true, value: { bytes: body, outcome: 'complete', codings: [] } };
  if (typeof DecompressionStream === 'undefined')
    return { ok: false, reason: 'This browser has no decompression support.' };
  const limit = Math.max(1, Math.floor(maxBytes));
  let bytes = body;
  const undone: ContentCoding[] = [];
  for (const coding of [...codings].reverse()) {
    const format: StreamFormat =
      coding === 'gzip' ? 'gzip' : coding === 'br' ? 'brotli' : deflateFormat(bytes);
    if (!supportsFormat(format))
      return undone.length === 0
        ? { ok: false, reason: `This browser cannot decode ${coding}.` }
        : {
            ok: true,
            value: {
              bytes,
              outcome: 'corrupt',
              codings: undone,
              detail: `this browser cannot decode ${coding}`,
            },
          };
    let step: Awaited<ReturnType<typeof inflate>>;
    try {
      step = await inflate(bytes, format, limit);
    } catch (err) {
      return {
        ok: false,
        reason: err instanceof Error ? err.message.slice(0, 200) : `Could not decode ${coding}.`,
      };
    }
    undone.push(coding);
    bytes = step.bytes;
    if (step.outcome !== 'complete')
      return {
        ok: true,
        value: {
          bytes,
          outcome: step.outcome,
          codings: undone,
          ...(step.detail ? { detail: step.detail } : {}),
        },
      };
  }
  return { ok: true, value: { bytes, outcome: 'complete', codings: undone } };
}
