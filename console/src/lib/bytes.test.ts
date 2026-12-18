import { describe, expect, it } from 'vitest';
import {
  byteToGlyph,
  formatBytes,
  formatOffset,
  fromBase64,
  fromHex,
  latin1,
  looksBinary,
  parseOffset,
  toBase64,
  toEscaped,
  toHex,
  toPrintableText,
  utf8,
} from './bytes';
import { createRng } from './random';
import { sha256Hex } from './sha256';

describe('bytes', () => {
  it('hex round-trips', () => {
    const b = new Uint8Array([0, 1, 0x7f, 0x80, 0xff]);
    expect(toHex(b)).toBe('00017f80ff');
    expect(toHex(b, ' ')).toBe('00 01 7f 80 ff');
    expect(fromHex('00 01 7F:80-ff')).toEqual(b);
    expect(fromHex('0x0a0b')).toEqual(new Uint8Array([10, 11]));
    expect(fromHex('abc')).toBeNull();
    expect(fromHex('zz')).toBeNull();
  });

  it('base64 matches the platform encoder for every length', () => {
    const rng = createRng(7);
    for (let len = 0; len < 64; len++) {
      const b = rng.bytes(len);
      const expected = Buffer.from(b).toString('base64');
      expect(toBase64(b)).toBe(expected);
      expect(fromBase64(expected)).toEqual(b);
    }
    expect(fromBase64('***')).toBeNull();
  });

  it('escapes bytes as a valid string literal', () => {
    expect(toEscaped(utf8('GET / HTTP/1.1\r\n'))).toBe('GET / HTTP/1.1\\r\\n');
    expect(toEscaped(new Uint8Array([0x22, 0x5c, 0x00, 0xff, 0x09]))).toBe('\\"\\\\\\x00\\xff\\t');
  });

  it('decodes latin1 losslessly, in chunks', () => {
    const b = new Uint8Array(20000).map((_, i) => i % 256);
    const s = latin1(b);
    expect(s.length).toBe(20000);
    expect(s.charCodeAt(255)).toBe(255);
    expect(latin1(b, 10, 12)).toBe('\x0a\x0b');
    expect(latin1(b, -5, 999999).length).toBe(20000);
  });

  it('formats glyphs, text, sizes and offsets', () => {
    expect(byteToGlyph(0x41)).toBe('A');
    expect(byteToGlyph(0x00)).toBe('·');
    expect(toPrintableText(new Uint8Array([0x41, 0x00, 0x0a]))).toBe('A.\n');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(1048576)).toBe('1.0 MB');
    expect(formatOffset(255)).toBe('0x000000ff');
    expect(parseOffset('0x10')).toBe(16);
    expect(parseOffset('20h')).toBe(32);
    expect(parseOffset('42')).toBe(42);
    expect(parseOffset('nope')).toBeNull();
  });

  it('detects binary content', () => {
    expect(looksBinary(utf8('hello\nworld'))).toBe(false);
    expect(looksBinary(new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x00]))).toBe(true);
  });
});

describe('sha256', () => {
  it('matches the FIPS 180-4 test vectors', () => {
    expect(sha256Hex(utf8(''))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(sha256Hex(utf8('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(sha256Hex(utf8('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
  });

  it('agrees with node:crypto on random inputs', async () => {
    const { createHash } = await import('node:crypto');
    const rng = createRng(1);
    for (const len of [1, 55, 56, 63, 64, 65, 1000, 70000]) {
      const b = rng.bytes(len);
      expect(sha256Hex(b)).toBe(createHash('sha256').update(b).digest('hex'));
    }
  });
});
