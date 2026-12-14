import {
  Bug,
  FileCode2,
  Globe,
  Network,
  Search,
  Server,
  UserRound,
  type LucideIcon,
} from 'lucide-react';
import { useEffect, useId, useMemo, useState, type KeyboardEvent } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { useGlobalSearch } from '@/api/queries';
import { useAuth } from '@/auth';
import { cx, Dialog, Spinner, TextInput } from '@/components';
import { ENTITY_KIND_LABEL } from '@/domain/vocab';
import { linkFor, type LinkableKind } from '@/investigation/EntityLink';
import { parseIpv4, quoteValue } from '@/lib/query';
import { MODULES, moduleVisible } from '@/modules/registry';
import { paths } from '../paths';
import { withGlobalParams } from '../navigation';
import styles from './Shell.module.css';

interface Option {
  id: string;
  section: 'Search' | 'Entities' | 'Modules';
  label: string;
  detail?: string;
  kind: string;
  icon: LucideIcon;
  to: string;
}

const KIND_ICON: Record<LinkableKind, LucideIcon> = {
  decoy: Server,
  actor: UserRound,
  session: Network,
  artifact: FileCode2,
  vulnerability: Bug,
  ip: Globe,
};

function isTypingTarget(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  return (
    el.isContentEditable ||
    el.tagName === 'INPUT' ||
    el.tagName === 'TEXTAREA' ||
    el.tagName === 'SELECT'
  );
}

/** Searches sessions for free text, or a source address when the text is an IPv4 address. */
export function sessionQueryFor(text: string): string {
  const t = text.trim();
  if (parseIpv4(t) !== null) return `source.ip:${t}`;
  if (/^CVE-\d{4}-\d{4,}$/i.test(t)) return `rshoney.attribution.vuln:${t.toUpperCase()}`;
  return /\s/.test(t) ? quoteValue(t) : t;
}

/**
 * Global search (command palette): ⌘K / Ctrl+K or "/" opens it. Finds entities by id or name,
 * modules by title, and always offers a sessions search for the text.
 */
export function GlobalSearch() {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState('');
  const [active, setActive] = useState(0);
  const navigate = useNavigate();
  const location = useLocation();
  const { user } = useAuth();
  const listId = useId();
  const results = useGlobalSearch(open ? text : '');

  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if ((e.key === 'k' || e.key === 'K') && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setOpen(true);
      } else if (
        e.key === '/' &&
        !e.metaKey &&
        !e.ctrlKey &&
        !e.altKey &&
        !isTypingTarget(e.target)
      ) {
        e.preventDefault();
        setOpen(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const options = useMemo<Option[]>(() => {
    const t = text.trim();
    const out: Option[] = [];
    if (t) {
      out.push({
        id: 'search',
        section: 'Search',
        label: `Search sessions for “${t}”`,
        detail: sessionQueryFor(t),
        kind: 'Sessions',
        icon: Search,
        to: withGlobalParams(paths.sessionsQuery(sessionQueryFor(t)), location.search),
      });
      for (const hit of (t.length >= 2 ? results.data : undefined) ?? []) {
        out.push({
          id: `${hit.kind}:${hit.id}`,
          section: 'Entities',
          label: hit.label,
          detail: hit.detail,
          kind: hit.kind === 'ip' ? 'Address' : ENTITY_KIND_LABEL[hit.kind],
          icon: KIND_ICON[hit.kind],
          to:
            hit.kind === 'ip'
              ? withGlobalParams(linkFor('ip', hit.id), location.search)
              : linkFor(hit.kind, hit.id),
        });
      }
    }
    const lower = t.toLowerCase();
    for (const m of MODULES) {
      if (!moduleVisible(m, user?.roles ?? [])) continue;
      if (
        lower &&
        !m.title.toLowerCase().includes(lower) &&
        !m.summary.toLowerCase().includes(lower)
      )
        continue;
      out.push({
        id: `module:${m.id}`,
        section: 'Modules',
        label: m.title,
        detail: m.summary,
        kind: 'Module',
        icon: m.icon,
        to: withGlobalParams(m.path, location.search),
      });
    }
    return out.slice(0, 40);
  }, [text, results.data, location.search, user]);

  const close = () => {
    setOpen(false);
    setText('');
    setActive(0);
  };

  const go = (o: Option | undefined) => {
    if (!o) return;
    close();
    navigate(o.to);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActive((a) => Math.min(options.length - 1, a + 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActive((a) => Math.max(0, a - 1));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      go(options[active]);
    }
  };

  const optionId = (i: number) => `${listId}-${i}`;
  let lastSection = '';

  return (
    <>
      <button
        type="button"
        className={styles.searchTrigger}
        onClick={() => setOpen(true)}
        aria-label="Search (Control K or slash)"
      >
        <Search size={14} aria-hidden="true" />
        <span>Search sessions, addresses, actors, CVEs…</span>
        <kbd className={styles.kbd}>⌘K</kbd>
      </button>
      <Dialog open={open} onClose={close} title="Search" size="lg">
        <div className={styles.palette}>
          <TextInput
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={options[active] ? optionId(active) : undefined}
            aria-label="Search text"
            placeholder="Address, session id, actor, CVE, hash, or any text"
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setActive(0);
            }}
            onKeyDown={onKeyDown}
            data-autofocus
            autoComplete="off"
            spellCheck={false}
          />
          <ul id={listId} role="listbox" aria-label="Results" className={styles.paletteList}>
            {options.map((o, i) => {
              const header = o.section !== lastSection ? o.section : null;
              lastSection = o.section;
              const Icon = o.icon;
              return (
                <li key={o.id} role="presentation">
                  {header && (
                    <div className={styles.paletteSection} role="presentation">
                      {header}
                    </div>
                  )}
                  {/* Options of an aria-activedescendant combobox: the input owns keyboard handling. */}
                  {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events */}
                  <div
                    id={optionId(i)}
                    role="option"
                    tabIndex={-1}
                    aria-selected={i === active}
                    className={cx(styles.paletteOption)}
                    onClick={() => go(o)}
                    onMouseMove={() => setActive(i)}
                  >
                    <Icon size={14} aria-hidden="true" />
                    <span style={{ minWidth: 0 }}>
                      <span className={styles.paletteLabel} style={{ display: 'block' }}>
                        {o.label}
                      </span>
                      {o.detail && (
                        <span className={styles.paletteDetail} style={{ display: 'block' }}>
                          {o.detail}
                        </span>
                      )}
                    </span>
                    <span className={styles.paletteKind}>{o.kind}</span>
                  </div>
                </li>
              );
            })}
          </ul>
          <div className={styles.paletteHint} aria-live="polite">
            {results.isFetching ? (
              <Spinner label="Searching" />
            ) : (
              `${options.length} results · ↑↓ to move · Enter to open · Esc to close`
            )}
          </div>
        </div>
      </Dialog>
    </>
  );
}
