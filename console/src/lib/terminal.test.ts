import { describe, expect, it } from 'vitest';
import { createRng } from './random';
import { playbackTimes, typedCommands, VirtualTerminal } from './terminal';

describe('VirtualTerminal', () => {
  it('renders text, carriage returns and backspaces', () => {
    const t = new VirtualTerminal({ cols: 20, rows: 5 });
    t.write('hello\r\nworld\rW\r\n');
    t.write('abc\b\bX');
    expect(t.text()).toBe('hello\nWorld\naXc');
  });

  it('applies SGR colours as styled runs', () => {
    const t = new VirtualTerminal({ cols: 40, rows: 3 });
    t.write('a\x1b[1;31mred\x1b[0mb');
    const runs = t.snapshot()[0]!;
    expect(runs.map((r) => r.text)).toEqual(['a', 'red', 'b']);
    expect(runs[1]!.style).toMatchObject({ fg: 1, bold: true });
  });

  it('erases lines and clears the screen', () => {
    const t = new VirtualTerminal({ cols: 20, rows: 3 });
    t.write('abcdef\x1b[3D\x1b[K');
    expect(t.text()).toBe('abc');
    t.write('\r\nmore\x1b[2J\x1b[Hx');
    expect(t.text()).toBe('x');
  });

  it('wraps at the column limit and bounds the scrollback', () => {
    const t = new VirtualTerminal({ cols: 10, rows: 2, scrollback: 3 });
    t.write('0123456789AB');
    expect(t.text()).toBe('0123456789\nAB');
    for (let i = 0; i < 20; i++) t.write(`line${i}\r\n`);
    expect(t.snapshot().length).toBeLessThanOrEqual(5);
    expect(t.dropped).toBeGreaterThan(0);
  });

  it('ignores OSC titles and private modes', () => {
    const t = new VirtualTerminal({ cols: 30, rows: 3 });
    t.write('\x1b]0;root@host: ~\x07\x1b[?2004hprompt$ ');
    expect(t.text()).toBe('prompt$');
  });

  it('never throws on arbitrary input', () => {
    const rng = createRng(11);
    const pieces = [
      '\x1b',
      '[',
      ']',
      ';',
      '9999999',
      'm',
      'H',
      'J',
      'K',
      'A',
      '\r',
      '\n',
      '\b',
      '\t',
      'x',
      '\x07',
      '?',
      '38;5;300m',
    ];
    for (let i = 0; i < 300; i++) {
      const t = new VirtualTerminal({ cols: 12, rows: 4, scrollback: 10 });
      let s = '';
      for (let j = 0; j < 60; j++) s += rng.pick(pieces);
      expect(() => t.write(s)).not.toThrow();
      expect(t.snapshot().length).toBeLessThanOrEqual(14);
    }
  });
});

describe('recorded streams', () => {
  it('compresses idle gaps', () => {
    const ev = [
      { t: 0, kind: 'o' as const, data: 'a' },
      { t: 500, kind: 'o' as const, data: 'b' },
      { t: 60_500, kind: 'o' as const, data: 'c' },
    ];
    expect(playbackTimes(ev, null)).toEqual([0, 500, 60_500]);
    expect(playbackTimes(ev, 2000)).toEqual([0, 500, 2500]);
  });

  it('reconstructs typed commands with editing keys', () => {
    const ev = [
      { t: 10, kind: 'i' as const, data: 'unamx' },
      { t: 20, kind: 'i' as const, data: '\x7fe -a\r' },
      { t: 30, kind: 'o' as const, data: 'Linux' },
      { t: 40, kind: 'i' as const, data: 'id\r' },
    ];
    expect(typedCommands(ev)).toEqual([
      { t: 10, text: 'uname -a' },
      { t: 40, text: 'id' },
    ]);
  });
});
