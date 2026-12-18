/**
 * Decodes the escaped excerpts of a diff (`diff@1` findings: printable ASCII as-is, `\r` `\n`
 * `\t` `\0` `\\` `\"` `\'` and `\xNN`) back to bytes for the byte viewer. Anything that is not a
 * known escape is kept literally (UTF-8), so a malformed excerpt never throws and never loses
 * bytes. The input is bounded by the caller's excerpt length.
 */

const HEX = /^[0-9a-fA-F]{2}$/;
const SIMPLE: Record<string, number> = {
  r: 0x0d,
  n: 0x0a,
  t: 0x09,
  '0': 0x00,
  '\\': 0x5c,
  '"': 0x22,
  "'": 0x27,
};

/** Largest excerpt decoded (characters); longer input is cut, as the API's excerpts are. */
export const MAX_EXCERPT = 64 * 1024;

export function unescapeExcerpt(text: string | null | undefined): Uint8Array {
  // Code points, so characters outside the BMP are encoded whole.
  const s = Array.from((text ?? '').slice(0, MAX_EXCERPT));
  const out: number[] = [];
  const encoder = new TextEncoder();
  for (let i = 0; i < s.length; i++) {
    const c = s[i] ?? '';
    if (c === '\\' && i + 1 < s.length) {
      const n = s[i + 1] ?? '';
      const simple = SIMPLE[n];
      if (simple !== undefined) {
        out.push(simple);
        i++;
        continue;
      }
      const hex = `${s[i + 2] ?? ''}${s[i + 3] ?? ''}`;
      if (n === 'x' && HEX.test(hex)) {
        out.push(Number.parseInt(hex, 16));
        i += 3;
        continue;
      }
    }
    const code = c.charCodeAt(0);
    if (code < 0x80) out.push(code);
    else for (const b of encoder.encode(c)) out.push(b);
  }
  return Uint8Array.from(out);
}
