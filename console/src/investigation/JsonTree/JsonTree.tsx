import { useState } from 'react';
import { CopyButton } from '@/components';
import { toJson } from '@/lib/export';
import styles from './JsonTree.module.css';

export interface JsonTreeProps {
  value: unknown;
  /** Accessible name. */
  label: string;
  /** Levels expanded on first render (root is level 0). */
  defaultExpandDepth?: number;
  /** Strings longer than this are truncated with a "show all" control. */
  maxStringLength?: number;
  /** Show a "Copy JSON" button. */
  copyable?: boolean;
}

const CHUNK = 100;
const MAX_DEPTH = 64;

type Kind = 'object' | 'array' | 'string' | 'number' | 'boolean' | 'null' | 'other';

function kindOf(v: unknown): Kind {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (v instanceof Uint8Array) return 'other';
  switch (typeof v) {
    case 'object':
      return 'object';
    case 'string':
      return 'string';
    case 'number':
      return 'number';
    case 'boolean':
      return 'boolean';
    default:
      return 'other';
  }
}

function entriesOf(v: unknown, kind: Kind): [string, unknown][] {
  if (kind === 'array') return (v as unknown[]).map((x, i) => [String(i), x]);
  if (kind === 'object') return Object.entries(v as Record<string, unknown>);
  return [];
}

function StringValue({ value, max }: { value: string; max: number }) {
  const [full, setFull] = useState(false);
  if (value.length <= max || full)
    return <span className={styles.string}>{JSON.stringify(value)}</span>;
  return (
    <>
      <span className={styles.string}>{JSON.stringify(value.slice(0, max))}…</span>{' '}
      <button type="button" className={styles.more} onClick={() => setFull(true)}>
        show all {value.length.toLocaleString('en-GB')} characters
      </button>
    </>
  );
}

function Leaf({ value, kind, max }: { value: unknown; kind: Kind; max: number }) {
  switch (kind) {
    case 'string':
      return <StringValue value={value as string} max={max} />;
    case 'number':
      return <span className={styles.number}>{String(value)}</span>;
    case 'boolean':
      return <span className={styles.bool}>{String(value)}</span>;
    case 'null':
      return <span className={styles.null}>null</span>;
    default:
      return (
        <span className={styles.meta}>
          {value instanceof Uint8Array ? `<${value.length} bytes>` : String(value)}
        </span>
      );
  }
}

function Node({
  name,
  value,
  depth,
  expandDepth,
  max,
}: {
  name: string | null;
  value: unknown;
  depth: number;
  expandDepth: number;
  max: number;
}) {
  const kind = kindOf(value);
  const container = kind === 'object' || kind === 'array';
  const [open, setOpen] = useState(depth < expandDepth);
  const [shown, setShown] = useState(CHUNK);
  const keyLabel =
    name !== null ? <span className={styles.key}>{JSON.stringify(name)}</span> : null;

  if (!container) {
    return (
      <li className={styles.item}>
        {keyLabel}
        {keyLabel && ': '}
        <Leaf value={value} kind={kind} max={max} />
      </li>
    );
  }
  const entries = entriesOf(value, kind);
  const [openCh, closeCh] = kind === 'array' ? ['[', ']'] : ['{', '}'];
  const size = `${entries.length} ${kind === 'array' ? (entries.length === 1 ? 'item' : 'items') : entries.length === 1 ? 'key' : 'keys'}`;
  if (entries.length === 0) {
    return (
      <li className={styles.item}>
        {keyLabel}
        {keyLabel && ': '}
        <span className={styles.meta}>
          {openCh}
          {closeCh}
        </span>
      </li>
    );
  }
  if (depth >= MAX_DEPTH) {
    return (
      <li className={styles.item}>
        {keyLabel}
        {keyLabel && ': '}
        <span className={styles.meta}>
          {openCh}… {size} (nesting limit){closeCh}
        </span>
      </li>
    );
  }
  return (
    <li className={styles.item}>
      <button
        type="button"
        className={styles.toggle}
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <span className={styles.caret} aria-hidden="true">
          {open ? '▾' : '▸'}
        </span>
        {keyLabel}
        {keyLabel && ': '}
        <span className={styles.meta}>
          {openCh}
          {open ? '' : ` ${size} ${closeCh}`}
        </span>
      </button>
      {open && (
        <>
          <ul className={styles.list}>
            {entries.slice(0, shown).map(([k, v]) => (
              <Node
                key={k}
                name={kind === 'array' ? null : k}
                value={v}
                depth={depth + 1}
                expandDepth={expandDepth}
                max={max}
              />
            ))}
            {entries.length > shown && (
              <li>
                <button
                  type="button"
                  className={styles.more}
                  onClick={() => setShown((n) => n + CHUNK)}
                >
                  show {Math.min(CHUNK, entries.length - shown)} more of {entries.length - shown}{' '}
                  remaining
                </button>
              </li>
            )}
          </ul>
          <span className={styles.meta}>{closeCh}</span>
        </>
      )}
    </li>
  );
}

/**
 * Collapsible JSON viewer for event documents and decoded bodies. Large arrays and objects are
 * rendered in chunks of 100 children and long strings are truncated, so hostile payloads cannot
 * freeze the page. Disclosure buttons are keyboard operable.
 */
export function JsonTree({
  value,
  label,
  defaultExpandDepth = 2,
  maxStringLength = 500,
  copyable = true,
}: JsonTreeProps) {
  return (
    <div className={styles.root}>
      {copyable && (
        <div className={styles.toolbar}>
          <CopyButton value={() => toJson(value)} label="Copy JSON" iconOnly={false} />
        </div>
      )}
      <ul className={`${styles.list} ${styles.rootList}`} aria-label={label}>
        <Node
          name={null}
          value={value}
          depth={0}
          expandDepth={defaultExpandDepth}
          max={maxStringLength}
        />
      </ul>
    </div>
  );
}
