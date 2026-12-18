/**
 * Minimal, bounded terminal emulator for replaying recorded interactive streams (SSH, telnet,
 * CLI and webshell sessions). It understands enough of ECMA-48 / VT100 to render what attackers'
 * shells print — printable text, CR, LF, BS, TAB, SGR colours, erase and cursor movement — and
 * ignores everything else. Input is attacker-controlled: parameters are clamped, the scrollback is
 * bounded, and no sequence can make it throw.
 */

export interface CellStyle {
  fg: number | null;
  bg: number | null;
  bold: boolean;
  inverse: boolean;
}

export interface StyledRun {
  text: string;
  style: CellStyle;
}

const DEFAULT_STYLE: CellStyle = { fg: null, bg: null, bold: false, inverse: false };

interface Cell {
  ch: string;
  style: CellStyle;
}

export interface TerminalOptions {
  cols: number;
  rows: number;
  /** Lines kept above the screen. */
  scrollback: number;
}

export const DEFAULT_TERMINAL_OPTIONS: TerminalOptions = { cols: 120, rows: 32, scrollback: 2000 };

const MAX_PARAMS = 16;
const MAX_PARAM_VALUE = 9999;
const MAX_SEQUENCE_LENGTH = 256;

type ParserState = 'ground' | 'escape' | 'csi' | 'osc' | 'osc_escape' | 'charset';

export class VirtualTerminal {
  readonly cols: number;
  readonly rows: number;
  readonly scrollbackLimit: number;
  private lines: Cell[][] = [];
  /** Cursor row relative to the top of the screen (0..rows-1). */
  private cursorRow = 0;
  private cursorCol = 0;
  private style: CellStyle = { ...DEFAULT_STYLE };
  private state: ParserState = 'ground';
  private seq = '';
  /** Total lines that fell off the scrollback. */
  dropped = 0;

  constructor(options: Partial<TerminalOptions> = {}) {
    const o = { ...DEFAULT_TERMINAL_OPTIONS, ...options };
    this.cols = clamp(Math.floor(o.cols), 10, 1000);
    this.rows = clamp(Math.floor(o.rows), 2, 500);
    this.scrollbackLimit = clamp(Math.floor(o.scrollback), 0, 100_000);
    this.reset();
  }

  reset(): void {
    this.lines = [];
    for (let i = 0; i < this.rows; i++) this.lines.push([]);
    this.cursorRow = 0;
    this.cursorCol = 0;
    this.style = { ...DEFAULT_STYLE };
    this.state = 'ground';
    this.seq = '';
    this.dropped = 0;
  }

  private get screenTop(): number {
    return this.lines.length - this.rows;
  }

  private currentLine(): Cell[] {
    const idx = this.screenTop + this.cursorRow;
    let line = this.lines[idx];
    if (!line) {
      line = [];
      this.lines[idx] = line;
    }
    return line;
  }

  private lineFeed(): void {
    if (this.cursorRow < this.rows - 1) {
      this.cursorRow++;
      return;
    }
    this.lines.push([]);
    const excess = this.lines.length - this.rows - this.scrollbackLimit;
    if (excess > 0) {
      this.lines.splice(0, excess);
      this.dropped += excess;
    }
  }

  private put(ch: string): void {
    if (this.cursorCol >= this.cols) {
      this.cursorCol = 0;
      this.lineFeed();
    }
    const line = this.currentLine();
    while (line.length < this.cursorCol) line.push({ ch: ' ', style: DEFAULT_STYLE });
    line[this.cursorCol] = { ch, style: this.style };
    this.cursorCol++;
  }

  write(data: string): void {
    for (const ch of data) this.consume(ch);
  }

  private consume(ch: string): void {
    const code = ch.codePointAt(0) ?? 0;
    switch (this.state) {
      case 'ground':
        this.ground(ch, code);
        return;
      case 'escape':
        if (ch === '[') {
          this.state = 'csi';
          this.seq = '';
        } else if (ch === ']') {
          this.state = 'osc';
          this.seq = '';
        } else if (ch === '(' || ch === ')' || ch === '*' || ch === '+') {
          this.state = 'charset';
        } else if (ch === 'c') {
          this.reset();
        } else {
          // ESC 7, ESC 8, ESC M and others: ignored.
          this.state = 'ground';
        }
        return;
      case 'charset':
        this.state = 'ground';
        return;
      case 'csi':
        if (code >= 0x40 && code <= 0x7e) {
          this.csi(this.seq, ch);
          this.state = 'ground';
          this.seq = '';
        } else if (code === 0x1b) {
          this.state = 'escape';
          this.seq = '';
        } else if (this.seq.length < MAX_SEQUENCE_LENGTH) {
          this.seq += ch;
        } else {
          this.state = 'ground';
          this.seq = '';
        }
        return;
      case 'osc':
        if (code === 0x07) this.state = 'ground';
        else if (code === 0x1b) this.state = 'osc_escape';
        else if (this.seq.length >= MAX_SEQUENCE_LENGTH * 16) this.state = 'ground';
        else this.seq += ch;
        return;
      case 'osc_escape':
        this.state = 'ground';
        return;
    }
  }

  private ground(ch: string, code: number): void {
    if (code === 0x1b) {
      this.state = 'escape';
      return;
    }
    if (code === 0x0a || code === 0x0b || code === 0x0c) {
      this.lineFeed();
      return;
    }
    if (code === 0x0d) {
      this.cursorCol = 0;
      return;
    }
    if (code === 0x08) {
      if (this.cursorCol > 0) this.cursorCol--;
      return;
    }
    if (code === 0x09) {
      const next = Math.min(this.cols - 1, (Math.floor(this.cursorCol / 8) + 1) * 8);
      while (this.cursorCol < next) this.put(' ');
      return;
    }
    if (code < 0x20 || code === 0x7f || (code >= 0x80 && code < 0xa0)) {
      // Other C0/C1 controls (BEL, SO, SI, ...) are not printed.
      return;
    }
    this.put(ch);
  }

  private csi(paramText: string, final: string): void {
    const priv =
      paramText.startsWith('?') || paramText.startsWith('>') || paramText.startsWith('=');
    const raw = (priv ? paramText.slice(1) : paramText).split(';').slice(0, MAX_PARAMS);
    const params = raw.map((p) => {
      const n = parseInt(p, 10);
      return Number.isFinite(n) ? clamp(n, 0, MAX_PARAM_VALUE) : 0;
    });
    const p0 = params[0] ?? 0;
    const n1 = Math.max(1, p0);
    if (priv) return; // DEC private modes (cursor visibility, bracketed paste...) are ignored.
    switch (final) {
      case 'm':
        this.sgr(params.length === 0 ? [0] : params);
        return;
      case 'A':
        this.cursorRow = clamp(this.cursorRow - n1, 0, this.rows - 1);
        return;
      case 'B':
        this.cursorRow = clamp(this.cursorRow + n1, 0, this.rows - 1);
        return;
      case 'C':
        this.cursorCol = clamp(this.cursorCol + n1, 0, this.cols - 1);
        return;
      case 'D':
        this.cursorCol = clamp(this.cursorCol - n1, 0, this.cols - 1);
        return;
      case 'G':
        this.cursorCol = clamp(n1 - 1, 0, this.cols - 1);
        return;
      case 'H':
      case 'f':
        this.cursorRow = clamp(Math.max(1, p0) - 1, 0, this.rows - 1);
        this.cursorCol = clamp(Math.max(1, params[1] ?? 0) - 1, 0, this.cols - 1);
        return;
      case 'K': {
        const line = this.currentLine();
        if (p0 === 0) line.length = Math.min(line.length, this.cursorCol);
        else if (p0 === 1)
          for (let i = 0; i <= this.cursorCol && i < line.length; i++)
            line[i] = { ch: ' ', style: DEFAULT_STYLE };
        else line.length = 0;
        return;
      }
      case 'J': {
        const top = this.screenTop;
        if (p0 === 2 || p0 === 3) {
          for (let r = 0; r < this.rows; r++) this.lines[top + r] = [];
          if (p0 === 3) {
            this.dropped += top;
            this.lines.splice(0, top);
          }
        } else if (p0 === 0) {
          this.currentLine().length = Math.min(this.currentLine().length, this.cursorCol);
          for (let r = this.cursorRow + 1; r < this.rows; r++) this.lines[top + r] = [];
        } else if (p0 === 1) {
          for (let r = 0; r < this.cursorRow; r++) this.lines[top + r] = [];
        }
        return;
      }
      default:
        return;
    }
  }

  private sgr(params: number[]): void {
    let s = { ...this.style };
    for (let i = 0; i < params.length; i++) {
      const p = params[i] ?? 0;
      if (p === 0) s = { ...DEFAULT_STYLE };
      else if (p === 1) s.bold = true;
      else if (p === 22) s.bold = false;
      else if (p === 7) s.inverse = true;
      else if (p === 27) s.inverse = false;
      else if (p >= 30 && p <= 37) s.fg = p - 30;
      else if (p >= 90 && p <= 97) s.fg = p - 90 + 8;
      else if (p === 39) s.fg = null;
      else if (p >= 40 && p <= 47) s.bg = p - 40;
      else if (p >= 100 && p <= 107) s.bg = p - 100 + 8;
      else if (p === 49) s.bg = null;
      else if (p === 38 || p === 48) {
        // Extended colours: 38;5;n or 38;2;r;g;b. Map 256-colour indices below 16, skip the rest.
        const mode = params[i + 1];
        if (mode === 5) {
          const idx = params[i + 2] ?? 0;
          if (idx < 16) {
            if (p === 38) s.fg = idx;
            else s.bg = idx;
          }
          i += 2;
        } else if (mode === 2) i += 4;
      }
    }
    this.style = s;
  }

  /** Cursor position relative to the returned snapshot lines. */
  cursor(): { line: number; col: number } {
    return { line: this.screenTop + this.cursorRow, col: this.cursorCol };
  }

  /** All lines (scrollback and screen), trailing empty screen lines trimmed, as styled runs. */
  snapshot(): StyledRun[][] {
    let last = this.lines.length - 1;
    const cursorLine = this.screenTop + this.cursorRow;
    while (last > cursorLine && (this.lines[last]?.length ?? 0) === 0) last--;
    const out: StyledRun[][] = [];
    for (let i = 0; i <= last; i++) out.push(toRuns(this.lines[i] ?? []));
    return out;
  }

  /** Plain text of the snapshot, lines joined with \n. */
  text(): string {
    return this.snapshot()
      .map((runs) =>
        runs
          .map((r) => r.text)
          .join('')
          .replace(/\s+$/, ''),
      )
      .join('\n');
  }
}

function toRuns(line: Cell[]): StyledRun[] {
  const runs: StyledRun[] = [];
  for (const cell of line) {
    const last = runs[runs.length - 1];
    if (last && sameStyle(last.style, cell.style)) last.text += cell.ch;
    else runs.push({ text: cell.ch, style: cell.style });
  }
  return runs;
}

function sameStyle(a: CellStyle, b: CellStyle): boolean {
  return (
    a === b || (a.fg === b.fg && a.bg === b.bg && a.bold === b.bold && a.inverse === b.inverse)
  );
}

function clamp(n: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, n));
}

// ---------------------------------------------------------------------------------------------
// Recorded streams.

/** One recorded chunk of an interactive stream (asciicast-like). */
export interface TerminalEvent {
  /** Milliseconds since the start of the stream. */
  t: number;
  /** 'o' output from the decoy, 'i' input typed by the client. */
  kind: 'o' | 'i';
  data: string;
}

/**
 * Maps recorded times to playback times, compressing idle gaps longer than `maxIdleMs`.
 * Returns playback times, in the same order as the events.
 */
export function playbackTimes(
  events: readonly TerminalEvent[],
  maxIdleMs: number | null,
): number[] {
  const out: number[] = [];
  let prevT = 0;
  let acc = 0;
  for (const e of events) {
    const t = Number.isFinite(e.t) ? Math.max(prevT, e.t) : prevT;
    let gap = t - prevT;
    if (maxIdleMs !== null && gap > maxIdleMs) gap = maxIdleMs;
    acc += gap;
    out.push(acc);
    prevT = t;
  }
  return out;
}

/** Reconstructs the command lines typed by the client from input events. */
export function typedCommands(
  events: readonly TerminalEvent[],
  maxLines = 5000,
): { t: number; text: string }[] {
  const out: { t: number; text: string }[] = [];
  let buf = '';
  let start: number | null = null;
  for (const e of events) {
    if (e.kind !== 'i') continue;
    for (const ch of e.data) {
      if (start === null) start = e.t;
      if (ch === '\r' || ch === '\n') {
        if (buf.length > 0 && out.length < maxLines) out.push({ t: start, text: buf });
        buf = '';
        start = null;
      } else if (ch === '\x7f' || ch === '\b') buf = buf.slice(0, -1);
      else if (ch === '\x03') {
        buf = '';
        start = null;
      } else if (ch >= ' ' && buf.length < 4096) buf += ch;
    }
  }
  if (buf.length > 0 && start !== null && out.length < maxLines) out.push({ t: start, text: buf });
  return out;
}
