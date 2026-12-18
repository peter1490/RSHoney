/**
 * Byte helpers used by the byte viewers. Every function accepts arbitrary attacker-controlled
 * bytes: no throwing on malformed input, no unbounded recursion.
 */

const HEX = '0123456789abcdef';
const HEX_TABLE: string[] = Array.from(
  { length: 256 },
  (_, i) => (HEX[i >> 4] ?? '0') + (HEX[i & 15] ?? '0'),
);

/** Two lower-case hex digits for a byte value. */
export function byteToHex(value: number): string {
  return HEX_TABLE[value & 0xff] ?? '00';
}

/** Contiguous lower-case hex, optionally separated. */
export function toHex(bytes: Uint8Array, separator = ''): string {
  const parts = new Array<string>(bytes.length);
  for (let i = 0; i < bytes.length; i++) parts[i] = byteToHex(bytes[i] ?? 0);
  return parts.join(separator);
}

/** Parses hex digits, ignoring whitespace, colons and an optional 0x prefix. Returns null when invalid. */
export function fromHex(input: string): Uint8Array | null {
  const clean = input.replace(/0x/gi, '').replace(/[\s:,-]/g, '');
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Standard base64 with padding. */
export function toBase64(bytes: Uint8Array): string {
  const out: string[] = [];
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out.push(
      (B64[(n >> 18) & 63] ?? '') +
        (B64[(n >> 12) & 63] ?? '') +
        (B64[(n >> 6) & 63] ?? '') +
        (B64[n & 63] ?? ''),
    );
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = (bytes[i] ?? 0) << 16;
    out.push((B64[(n >> 18) & 63] ?? '') + (B64[(n >> 12) & 63] ?? '') + '==');
  } else if (rest === 2) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8);
    out.push(
      (B64[(n >> 18) & 63] ?? '') + (B64[(n >> 12) & 63] ?? '') + (B64[(n >> 6) & 63] ?? '') + '=',
    );
  }
  return out.join('');
}

/** Decodes base64 (standard or URL-safe, padding optional). Returns null when invalid. */
export function fromBase64(input: string): Uint8Array | null {
  const clean = input.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (/[^A-Za-z0-9+/]/.test(clean) || clean.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let o = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const a = B64.indexOf(clean[i] ?? 'A');
    const b = B64.indexOf(clean[i + 1] ?? 'A');
    const c = i + 2 < clean.length ? B64.indexOf(clean[i + 2] ?? 'A') : 0;
    const d = i + 3 < clean.length ? B64.indexOf(clean[i + 3] ?? 'A') : 0;
    const n = (a << 18) | (b << 12) | (c << 6) | d;
    if (o < out.length) out[o++] = (n >> 16) & 0xff;
    if (o < out.length) out[o++] = (n >> 8) & 0xff;
    if (o < out.length) out[o++] = n & 0xff;
  }
  return out;
}

/** True for printable ASCII (0x20–0x7e). */
export function isPrintable(value: number): boolean {
  return value >= 0x20 && value <= 0x7e;
}

/** Character shown in the text column of a hex dump: printable ASCII, else a middle dot. */
export function byteToGlyph(value: number): string {
  return isPrintable(value) ? String.fromCharCode(value) : '·';
}

/**
 * Escaped string form: printable ASCII as-is, common controls as \r \n \t \0, backslash and
 * double quote escaped, everything else as \xNN. The result is valid in C, Python and JavaScript
 * string literals.
 */
export function toEscaped(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const v = bytes[i] ?? 0;
    if (v === 0x5c) parts.push('\\\\');
    else if (v === 0x22) parts.push('\\"');
    else if (v === 0x0a) parts.push('\\n');
    else if (v === 0x0d) parts.push('\\r');
    else if (v === 0x09) parts.push('\\t');
    else if (isPrintable(v)) parts.push(String.fromCharCode(v));
    else parts.push('\\x' + byteToHex(v));
  }
  return parts.join('');
}

/** Latin-1 decode: one character per byte, lossless and never throws. */
export function latin1(bytes: Uint8Array, start = 0, end = bytes.length): string {
  const s = Math.max(0, Math.min(start, bytes.length));
  const e = Math.max(s, Math.min(end, bytes.length));
  let out = '';
  const CHUNK = 0x2000;
  for (let i = s; i < e; i += CHUNK) {
    out += String.fromCharCode(...bytes.subarray(i, Math.min(e, i + CHUNK)));
  }
  return out;
}

/** Text form for copying: printable ASCII, newlines and tabs kept, other bytes replaced by '.'. */
export function toPrintableText(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const v = bytes[i] ?? 0;
    parts.push(isPrintable(v) || v === 0x0a || v === 0x09 ? String.fromCharCode(v) : '.');
  }
  return parts.join('');
}

/** UTF-8 encoding of a string. */
export function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** UTF-8 decoding that never throws (invalid sequences become U+FFFD). */
export function decodeUtf8(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

/** Heuristic: share of bytes that are not printable text. */
export function looksBinary(bytes: Uint8Array, sample = 4096): boolean {
  const n = Math.min(bytes.length, sample);
  if (n === 0) return false;
  let odd = 0;
  for (let i = 0; i < n; i++) {
    const v = bytes[i] ?? 0;
    if (v === 0) return true;
    if (!isPrintable(v) && v !== 0x0a && v !== 0x0d && v !== 0x09 && v < 0x80) odd++;
  }
  return odd / n > 0.1;
}

/** Human-readable size: 1.2 MB, 512 B. */
export function formatBytes(size: number): string {
  if (!Number.isFinite(size) || size < 0) return '—';
  if (size < 1024) return `${size} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = size / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[u] ?? 'TB'}`;
}

/** Offset as 0x-prefixed, zero-padded hex. */
export function formatOffset(offset: number, width = 8): string {
  return '0x' + Math.max(0, Math.floor(offset)).toString(16).padStart(width, '0');
}

/** Parses "0x1f", "1f h", or decimal "31". Returns null when invalid. */
export function parseOffset(input: string): number | null {
  const t = input.trim().toLowerCase();
  if (/^0x[0-9a-f]+$/.test(t)) return parseInt(t.slice(2), 16);
  if (/^[0-9a-f]+h$/.test(t)) return parseInt(t.slice(0, -1), 16);
  if (/^[0-9]+$/.test(t)) return parseInt(t, 10);
  return null;
}
