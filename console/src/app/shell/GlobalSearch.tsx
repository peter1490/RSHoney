import { Bug, Layers, Network, Search, Sparkles, UserRound, type LucideIcon } from 'lucide-react';
import { useEffect, useId, useMemo, useState, type KeyboardEvent } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { useApiQuery } from '@/api';
import type { HitKind } from '@/api/schemas';
import { useAuth } from '@/auth';
import { cx, Dialog, Spinner, TextInput } from '@/components';
import { parseIpv4, quoteValue } from '@/lib/query';
import { MODULES, moduleVisible } from '@/modules/registry';
import { consolePathOf } from '../apiLinks';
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

const HIT_ICON: Record<HitKind, LucideIcon> = {
  session: Network,
  actor: UserRound,
  campaign: Layers,
  exploit: Bug,
  novelty_candidate: Sparkles,
};

const HIT_LABEL: Record<HitKind, string> = {
  session: 'Session',
  actor: 'Actor',
  campaign: 'Campaign',
  exploit: 'Exploit',
  novelty_candidate: 'Novelty',
};

/** Hits per kind asked of `globalSearch`. */
const HITS_PER_KIND = 8;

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
  if (/^CVE-\d{4}-\d{4,}$/i.test(t)) return `vuln:${t.toUpperCase()}`;
  return quoteValue(t);
}

/**
 * Global search (command palette): ⌘K / Ctrl+K or "/" opens it. Asks the API's `globalSearch`
 * for sessions, actors, campaigns, exploits and novelty candidates, lists the modules by title,
 * and always offers a sessions search for the text. Hits link to console pages only.
 */
export function GlobalSearch() {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState('');
  const [active, setActive] = useState(0);
  const navigate = useNavigate();
  const location = useLocation();
  const { decide } = useAuth();
  const listId = useId();
  const term = text.trim();
  const searchable = open && term.length >= 2 && term.length <= 256;
  const results = useApiQuery(
    'globalSearch',
    searchable ? { query: { q: term, limit: HITS_PER_KIND } } : null,
    { staleTime: 30_000 },
  );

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
    const out: Option[] = [];
    if (term) {
      out.push({
        id: 'search',
        section: 'Search',
        label: `Search sessions for “${term}”`,
        detail: sessionQueryFor(term),
        kind: 'Sessions',
        icon: Search,
        to: withGlobalParams(paths.sessionsQuery(sessionQueryFor(term)), location.search),
      });
      for (const group of (searchable ? results.data?.groups : undefined) ?? []) {
        for (const hit of group.hits) {
          const to = consolePathOf(hit.href);
          if (!to) continue;
          out.push({
            id: `${group.kind}:${hit.id}`,
            section: 'Entities',
            label: hit.title,
            detail: hit.id,
            kind: HIT_LABEL[group.kind],
            icon: HIT_ICON[group.kind],
            to,
          });
        }
      }
    }
    const lower = term.toLowerCase();
    const holds = (p: Parameters<typeof decide>[0]) => decide(p).allowed;
    for (const m of MODULES) {
      if (!moduleVisible(m, holds)) continue;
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
    return out.slice(0, 60);
  }, [term, searchable, results.data, location.search, decide]);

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
        aria-keyshortcuts="Control+K Meta+K /"
      >
        <Search size={14} aria-hidden="true" />
        <span className={styles.searchLabel}>Search sessions, addresses, actors, CVEs…</span>
        <kbd className={styles.kbd} aria-hidden="true">
          ⌘K
        </kbd>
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
            ) : results.isError ? (
              'Entity search failed; sessions search and modules still work.'
            ) : (
              `${options.length} results · ↑↓ to move · Enter to open · Esc to close`
            )}
            {results.data && results.data.unavailable.length > 0 && (
              <span>
                {' '}
                · not searched: {results.data.unavailable.map((k) => HIT_LABEL[k]).join(', ')}
              </span>
            )}
          </div>
        </div>
      </Dialog>
    </>
  );
}
