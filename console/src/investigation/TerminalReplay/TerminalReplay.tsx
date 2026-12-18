import { Pause, Play, RotateCcw } from 'lucide-react';
import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
} from 'react';
import { Checkbox, cx, IconButton, Select } from '@/components';
import { formatClock } from '@/lib/format';
import {
  playbackTimes,
  typedCommands,
  VirtualTerminal,
  type CellStyle,
  type StyledRun,
  type TerminalEvent,
} from '@/lib/terminal';
import styles from './TerminalReplay.module.css';

export interface TerminalReplayProps {
  /** Recorded stream. Give the component a `key` per recording: state does not reset on change. */
  events: readonly TerminalEvent[];
  label: string;
  cols?: number;
  rows?: number;
  /** Idle gaps longer than this are shortened when "Skip idle" is on. */
  maxIdleMs?: number;
}

const SPEEDS = ['0.5', '1', '2', '4', '8', '16'] as const;
type Speed = (typeof SPEEDS)[number];
const TICK_MS = 50;
const SEEK_STEP_MS = 5000;

const FG_CLASS = [
  styles.fg0,
  styles.fg1,
  styles.fg2,
  styles.fg3,
  styles.fg4,
  styles.fg5,
  styles.fg6,
  styles.fg7,
  styles.fg8,
  styles.fg9,
  styles.fg10,
  styles.fg11,
  styles.fg12,
  styles.fg13,
  styles.fg14,
  styles.fg15,
];

/** Background colours for the 16 basic indices (kept in step with the .fgN classes). */
const BG_16 = [
  '#3b3b3b',
  '#e06c75',
  '#98c379',
  '#e5c07b',
  '#61afef',
  '#c678dd',
  '#56b6c2',
  '#d0d0d0',
  '#7f848e',
  '#ff7b86',
  '#b5e890',
  '#ffd88a',
  '#8cc8ff',
  '#e09cf2',
  '#7fd8e3',
  '#ffffff',
];

function xterm256(idx: number): string {
  if (idx < 16) return 'inherit';
  if (idx >= 232) {
    const g = 8 + (idx - 232) * 10;
    return `rgb(${g},${g},${g})`;
  }
  const n = idx - 16;
  const c = (v: number) => (v === 0 ? 0 : 55 + v * 40);
  return `rgb(${c(Math.floor(n / 36))},${c(Math.floor(n / 6) % 6)},${c(n % 6)})`;
}

function runProps(style: CellStyle): { className?: string; style?: CSSProperties } {
  const fg = style.inverse ? style.bg : style.fg;
  const bg = style.inverse ? (style.fg ?? 7) : style.bg;
  const css: CSSProperties = {};
  let className = style.bold ? styles.bold : undefined;
  if (fg !== null) {
    if (fg < 16) className = cx(className, FG_CLASS[fg]);
    else css.color = xterm256(fg);
  } else if (style.inverse) css.color = 'var(--term-bg)';
  if (bg !== null) css.background = bg < 16 ? (BG_16[bg] ?? BG_16[7]) : xterm256(bg);
  return { className, style: Object.keys(css).length ? css : undefined };
}

function Line({ runs }: { runs: StyledRun[] }) {
  return (
    <>
      {runs.map((r, i) => {
        const p = runProps(r.style);
        return p.className || p.style ? (
          <span key={i} className={p.className} style={p.style}>
            {r.text}
          </span>
        ) : (
          r.text
        );
      })}
      {'\n'}
    </>
  );
}

/** Index of the first event whose time is greater than `ms` (events up to it are applied). */
function appliedCount(times: readonly number[], ms: number): number {
  let lo = 0;
  let hi = times.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((times[mid] ?? 0) <= ms) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function render(
  events: readonly TerminalEvent[],
  count: number,
  cols: number,
  rows: number,
): VirtualTerminal {
  const term = new VirtualTerminal({ cols, rows, scrollback: 5000 });
  for (let i = 0; i < count; i++) {
    const e = events[i];
    if (e && e.kind === 'o') term.write(e.data);
  }
  return term;
}

/**
 * Timed playback of a recorded interactive stream (SSH, telnet, webshell), rendered by a bounded
 * terminal emulator. Play, pause, scrub, change speed, skip idle gaps, and jump to any typed
 * command. Keyboard: Space plays or pauses, ←/→ seek 5 s, Home/End jump to the ends.
 */
export function TerminalReplay({
  events,
  label,
  cols = 120,
  rows = 28,
  maxIdleMs = 2000,
}: TerminalReplayProps) {
  const [skipIdle, setSkipIdle] = useState(true);
  const [speed, setSpeed] = useState<Speed>('1');
  const [playing, setPlaying] = useState(false);
  const [position, setPosition] = useState(0);
  const times = useMemo(
    () => playbackTimes(events, skipIdle ? maxIdleMs : null),
    [events, skipIdle, maxIdleMs],
  );
  const duration = times[times.length - 1] ?? 0;
  const commands = useMemo(() => typedCommands(events), [events]);
  const scrubberId = useId();
  const screenRef = useRef<HTMLPreElement | null>(null);
  const termRef = useRef<{ term: VirtualTerminal; applied: number } | null>(null);
  /** Playback position for timer callbacks (kept in step by `seek`, the only writer). */
  const positionRef = useRef(0);
  const [frame, setFrame] = useState(() => {
    const term = render(events, appliedCount(times, 0), cols, rows);
    return { lines: term.snapshot(), applied: appliedCount(times, 0) };
  });

  /** Advances (or rebuilds) the terminal to `ms` and publishes a new frame. Called from handlers and timers only. */
  const seek = (ms: number, t: readonly number[] = times) => {
    const target = Math.max(0, Math.min(t[t.length - 1] ?? 0, ms));
    const count = appliedCount(t, target);
    let state = termRef.current;
    if (!state || count < state.applied) {
      state = { term: new VirtualTerminal({ cols, rows, scrollback: 5000 }), applied: 0 };
      termRef.current = state;
    }
    for (let i = state.applied; i < count; i++) {
      const e = events[i];
      if (e && e.kind === 'o') state.term.write(e.data);
    }
    state.applied = count;
    positionRef.current = target;
    setPosition(target);
    setFrame({ lines: state.term.snapshot(), applied: count });
  };

  const seekRef = useRef(seek);
  useEffect(() => {
    seekRef.current = seek;
  });

  useEffect(() => {
    if (!playing) return;
    const factor = Number(speed);
    const id = setInterval(() => {
      const next = positionRef.current + TICK_MS * factor;
      seekRef.current(next);
      if (next >= duration) setPlaying(false);
    }, TICK_MS);
    return () => clearInterval(id);
  }, [playing, speed, duration]);

  // Keep the newest output in view.
  useEffect(() => {
    const el = screenRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [frame]);

  const toggle = () => {
    if (!playing && position >= duration) seek(0);
    setPlaying((p) => !p);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    if (e.key === ' ' || e.key === 'k') {
      e.preventDefault();
      toggle();
    } else if (e.key === 'ArrowRight' || e.key === 'l') {
      e.preventDefault();
      seek(position + SEEK_STEP_MS);
    } else if (e.key === 'ArrowLeft' || e.key === 'j') {
      e.preventDefault();
      seek(position - SEEK_STEP_MS);
    } else if (e.key === 'Home') {
      e.preventDefault();
      seek(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      seek(duration);
    }
  };

  const onSkipIdle = (checked: boolean) => {
    const nextTimes = playbackTimes(events, checked ? maxIdleMs : null);
    const applied = frame.applied;
    setSkipIdle(checked);
    // Stay on the same event when the time base changes.
    seek(applied > 0 ? (nextTimes[applied - 1] ?? 0) : 0, nextTimes);
  };

  const commandTimes = useMemo(() => {
    // Recorded time of a command → playback time of its first event.
    return commands.map((c) => {
      let idx = events.findIndex((e) => e.t >= c.t);
      if (idx < 0) idx = events.length - 1;
      return times[idx] ?? 0;
    });
  }, [commands, events, times]);

  const visible = playing ? frame.lines.slice(-rows) : frame.lines;

  return (
    <div className={styles.root}>
      <div className={styles.player}>
        {/* Focusable screen with player keys (Space, arrows, Home, End), like a media player. */}
        {/* eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions */}
        <pre
          ref={screenRef}
          className={styles.screen}
          style={{ height: `calc(${rows} * 1.35em + 2 * var(--space-4))` }}
          tabIndex={0}
          role="region"
          aria-label={`${label}. Space plays or pauses, arrow keys seek.`}
          onKeyDown={onKeyDown}
        >
          {visible.map((runs, i) => (
            <Line key={i} runs={runs} />
          ))}
        </pre>
        <div className={styles.controls}>
          <IconButton
            size="sm"
            variant="primary"
            label={playing ? 'Pause' : 'Play'}
            icon={playing ? <Pause size={14} /> : <Play size={14} />}
            onClick={toggle}
            disabled={events.length === 0}
          />
          <IconButton
            size="sm"
            label="Restart"
            icon={<RotateCcw size={14} />}
            onClick={() => {
              setPlaying(false);
              seek(0);
            }}
          />
          <label htmlFor={scrubberId} className="visually-hidden">
            Playback position
          </label>
          <input
            id={scrubberId}
            type="range"
            className={styles.scrubber}
            min={0}
            max={Math.max(1, Math.round(duration))}
            step={100}
            value={Math.round(position)}
            aria-valuetext={`${formatClock(position)} of ${formatClock(duration)}`}
            onChange={(e) => seek(Number(e.target.value))}
          />
          <span className={styles.clock} aria-hidden="true">
            {formatClock(position)} / {formatClock(duration)}
          </span>
          <Select<Speed>
            aria-label="Playback speed"
            size="sm"
            value={speed}
            onChange={setSpeed}
            options={SPEEDS.map((s) => ({ value: s, label: `${s}×` }))}
          />
          <Checkbox
            label="Skip idle"
            checked={skipIdle}
            onChange={(e) => onSkipIdle(e.target.checked)}
          />
        </div>
      </div>
      <aside className={styles.commands} aria-label="Typed commands">
        <div className={styles.commandsHead}>Typed commands ({commands.length})</div>
        {commands.length === 0 ? (
          <p className={styles.empty}>No input recorded.</p>
        ) : (
          <ol className={styles.commandList}>
            {commands.map((c, i) => {
              const at = commandTimes[i] ?? 0;
              return (
                <li key={i}>
                  <button
                    type="button"
                    className={cx(
                      styles.command,
                      at <= position ? styles.commandDone : styles.commandPending,
                    )}
                    onClick={() => seek(at)}
                    title={`Jump to ${formatClock(at)}`}
                  >
                    <span className={styles.commandTime}>{formatClock(at)}</span>
                    <span className={styles.commandText}>{c.text}</span>
                  </button>
                </li>
              );
            })}
          </ol>
        )}
      </aside>
    </div>
  );
}
