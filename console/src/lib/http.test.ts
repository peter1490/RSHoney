import { describe, expect, it } from 'vitest';
import { latin1, utf8 } from './bytes';
import { decodeChunked, headerValue, parseHttpMessage } from './http';
import { createRng } from './random';

describe('parseHttpMessage', () => {
  it('parses a request with headers in wire order and exact casing', () => {
    const raw = utf8(
      'POST /remote/login HTTP/1.1\r\nHost: a.example\r\nuser-AGENT: x\r\nContent-Length: 3\r\n\r\nabc',
    );
    const m = parseHttpMessage(raw);
    expect(m.kind).toBe('request');
    expect(m.method).toBe('POST');
    expect(m.target).toBe('/remote/login');
    expect(m.headers.map((h) => h.name)).toEqual(['Host', 'user-AGENT', 'Content-Length']);
    expect(headerValue(m, 'user-agent')).toBe('x');
    expect(latin1(raw, m.body.start, m.body.end)).toBe('abc');
    expect(latin1(raw, m.headers[1]!.span.start, m.headers[1]!.span.end)).toBe('user-AGENT: x');
    expect(m.lineEnding).toBe('crlf');
    expect(m.anomalies).toEqual([]);
  });

  it('parses a response', () => {
    const m = parseHttpMessage(utf8('HTTP/1.1 404 Not Found\r\nServer: x\r\n\r\n'));
    expect(m.kind).toBe('response');
    expect(m.statusCode).toBe(404);
    expect(m.reason).toBe('Not Found');
  });

  it('reports anomalies instead of normalising them', () => {
    const m = parseHttpMessage(
      utf8(
        'GET /x HTTP/1.1\nHost: a\nHost: b\nbroken line\nX-Fold: a\n  b\nContent-Length: 10\n\nabc',
      ),
    );
    expect(m.lineEnding).toBe('lf');
    expect(m.anomalies).toEqual(
      expect.arrayContaining([
        'Bare LF line endings',
        'Duplicate host header (2×)',
        'Header line 3 has no colon',
        'Obsolete line folding',
        'Content-Length is 10 but 3 body bytes were captured',
      ]),
    );
    expect(m.headers.find((h) => h.name === 'X-Fold')?.value).toBe('a b');
  });

  it('handles truncated and non-HTTP input', () => {
    expect(parseHttpMessage(new Uint8Array()).kind).toBe('unknown');
    const t = parseHttpMessage(utf8('GET / HTTP/1.1\r\nHost: a\r\n'));
    expect(t.anomalies).toContain('Header section is not terminated by an empty line');
    expect(t.body.start).toBe(t.body.end);
    const bin = parseHttpMessage(new Uint8Array([0x16, 0x03, 0x01, 0x00, 0xa5]));
    expect(bin.kind).toBe('unknown');
  });

  it('never throws on arbitrary bytes and keeps spans in bounds', () => {
    const rng = createRng(99);
    const alphabet = utf8('GET HTTP/1.1 :\r\n\t ab\x00\xff');
    for (let i = 0; i < 400; i++) {
      const len = rng.int(0, 300);
      const b = new Uint8Array(len);
      for (let j = 0; j < len; j++)
        b[j] = rng.chance(0.8) ? alphabet[rng.int(0, alphabet.length - 1)]! : rng.int(0, 255);
      const m = parseHttpMessage(b, { maxHeaderBytes: 200, maxHeaders: 5 });
      expect(m.body.start).toBeGreaterThanOrEqual(0);
      expect(m.body.end).toBeLessThanOrEqual(b.length);
      expect(m.headers.length).toBeLessThanOrEqual(5);
      for (const h of m.headers) {
        expect(h.span.start).toBeLessThanOrEqual(h.span.end);
        expect(h.span.end).toBeLessThanOrEqual(b.length);
      }
    }
  });
});

describe('decodeChunked', () => {
  it('decodes chunked bodies and flags truncation', () => {
    expect(latin1(decodeChunked(utf8('3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n')).data)).toBe('abcde');
    expect(decodeChunked(utf8('3\r\nabc\r\n')).complete).toBe(false);
    const bad = decodeChunked(utf8('zz\r\nabc'));
    expect(bad.complete).toBe(false);
    expect(bad.data.length).toBe(0);
  });
});
