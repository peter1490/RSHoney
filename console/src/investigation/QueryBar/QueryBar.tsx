import { Bookmark, CircleHelp, Pencil, Search, Trash2, X } from 'lucide-react';
import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from 'react';
import {
  Button,
  Dialog,
  Field,
  IconButton,
  MenuButton,
  TextInput,
  type MenuEntry,
} from '@/components';
import {
  applySuggestion,
  completionContext,
  parseQuery,
  suggest,
  type FieldDescriptor,
  type Suggestion,
} from '@/lib/query';
import styles from './QueryBar.module.css';

export interface SavedQuery {
  id: string;
  name: string;
  query: string;
}

export interface QueryBarProps {
  /** The query currently applied (usually from the URL). */
  value: string;
  onSubmit: (query: string) => void;
  /** Fields of the dataset, for autocomplete and validation. */
  fields: readonly FieldDescriptor[];
  /** Extra value suggestions for a field (e.g. recent values), beyond the field's enumeration. */
  valueSuggestions?: (field: string) => readonly string[];
  savedSearches?: readonly SavedQuery[];
  onSaveSearch?: (name: string, query: string) => unknown;
  onDeleteSavedSearch?: (id: string) => unknown;
  /** Opens the editor of one saved search; the list offers it beside deleting. */
  onEditSavedSearch?: (id: string) => void;
  label?: string;
  placeholder?: string;
  busy?: boolean;
}

/**
 * Field:value search box with autocomplete over the field catalog, validation with positions,
 * saved searches and a syntax reference. ARIA combobox: ↑/↓ choose, Enter/Tab accept, Escape closes;
 * Enter without a suggestion runs the query.
 */
export function QueryBar({
  value,
  onSubmit,
  fields,
  valueSuggestions,
  savedSearches,
  onSaveSearch,
  onDeleteSavedSearch,
  onEditSavedSearch,
  label = 'Search query',
  placeholder = 'e.g. rshoney.severity:high source.ip:203.0.113.0/24 -tags:research-scanner',
  busy,
}: QueryBarProps) {
  const [draft, setDraft] = useState(value);
  const [cursor, setCursor] = useState(value.length);
  const [focused, setFocused] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);
  const [showErrors, setShowErrors] = useState(false);
  const [saveOpen, setSaveOpen] = useState(false);
  const [manageOpen, setManageOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [saveName, setSaveName] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);
  const pendingCursor = useRef<number | null>(null);
  const listboxId = useId();
  const errorsId = useId();
  const saveFormId = useId();

  // Follow external changes (navigation, saved search applied elsewhere).
  const [lastValue, setLastValue] = useState(value);
  if (value !== lastValue) {
    setLastValue(value);
    setDraft(value);
    setCursor(value.length);
    setShowErrors(false);
  }

  useEffect(() => {
    if (pendingCursor.current !== null && inputRef.current) {
      inputRef.current.setSelectionRange(pendingCursor.current, pendingCursor.current);
      pendingCursor.current = null;
    }
  });

  const parsed = useMemo(() => parseQuery(draft, fields), [draft, fields]);
  const errors = parsed.errors.filter((e) => e.severity === 'error');
  const ctx = useMemo(() => completionContext(draft, cursor), [draft, cursor]);
  const suggestions = useMemo<Suggestion[]>(() => {
    const extra =
      ctx.kind === 'value' && ctx.field && valueSuggestions ? valueSuggestions(ctx.field) : [];
    return suggest(ctx, fields, extra);
  }, [ctx, fields, valueSuggestions]);
  const open = focused && !dismissed && suggestions.length > 0;

  const accept = (s: Suggestion) => {
    const next = applySuggestion(draft, ctx, s);
    setDraft(next.query);
    setCursor(next.cursor);
    pendingCursor.current = next.cursor;
    setActiveIndex(-1);
    setDismissed(false);
  };

  const submit = (q: string) => {
    if (parseQuery(q, fields).errors.some((e) => e.severity === 'error')) {
      setShowErrors(true);
      return;
    }
    setShowErrors(false);
    setDismissed(true);
    onSubmit(q.trim());
  };

  const onFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    submit(draft);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setDismissed(false);
      setActiveIndex((i) => (suggestions.length ? (i + 1) % suggestions.length : -1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((i) => (suggestions.length ? (i <= 0 ? suggestions.length - 1 : i - 1) : -1));
    } else if ((e.key === 'Enter' || e.key === 'Tab') && open && activeIndex >= 0) {
      const s = suggestions[activeIndex];
      if (s) {
        e.preventDefault();
        accept(s);
      }
    } else if (e.key === 'Escape') {
      if (open) {
        e.preventDefault();
        setDismissed(true);
        setActiveIndex(-1);
      }
    }
  };

  const savedItems: MenuEntry[] = [
    ...(savedSearches ?? []).map((s): MenuEntry => ({
      id: s.id,
      label: s.name,
      description: s.query,
      onSelect: () => {
        setDraft(s.query);
        submit(s.query);
      },
    })),
    ...(savedSearches && savedSearches.length > 0
      ? [{ type: 'separator', id: 'sep' } as MenuEntry]
      : []),
    ...(onSaveSearch
      ? [
          {
            id: 'save',
            label: 'Save current search…',
            onSelect: () => setSaveOpen(true),
            disabled: draft.trim().length === 0,
          } as MenuEntry,
        ]
      : []),
    ...(onDeleteSavedSearch && savedSearches && savedSearches.length > 0
      ? [
          {
            id: 'manage',
            label: 'Manage saved searches…',
            onSelect: () => setManageOpen(true),
          } as MenuEntry,
        ]
      : []),
  ];

  const activeOptionId = open && activeIndex >= 0 ? `${listboxId}-o${activeIndex}` : undefined;

  return (
    <div className={styles.form}>
      <form role="search" aria-label={label} className={styles.form} onSubmit={onFormSubmit}>
        <div className={styles.row}>
          <div className={styles.inputWrap}>
            <Search size={15} className={styles.icon} aria-hidden="true" />
            <input
              ref={inputRef}
              className={styles.input}
              type="text"
              role="combobox"
              aria-label={label}
              aria-expanded={open}
              aria-controls={listboxId}
              aria-autocomplete="list"
              aria-activedescendant={activeOptionId}
              aria-invalid={showErrors && errors.length > 0 ? true : undefined}
              aria-describedby={showErrors && errors.length > 0 ? errorsId : undefined}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
              placeholder={placeholder}
              value={draft}
              maxLength={4096}
              onChange={(e) => {
                setDraft(e.target.value);
                setCursor(e.target.selectionStart ?? e.target.value.length);
                setDismissed(false);
                setActiveIndex(-1);
              }}
              onSelect={(e) => setCursor(e.currentTarget.selectionStart ?? 0)}
              onFocus={() => setFocused(true)}
              onBlur={() => setFocused(false)}
              onKeyDown={onKeyDown}
            />
            <div className={styles.inlineActions}>
              {draft && (
                <IconButton
                  label="Clear query"
                  icon={<X size={14} />}
                  size="sm"
                  onClick={() => {
                    setDraft('');
                    setCursor(0);
                    inputRef.current?.focus();
                  }}
                />
              )}
              <IconButton
                label="Query syntax and fields"
                icon={<CircleHelp size={14} />}
                size="sm"
                onClick={() => setHelpOpen(true)}
              />
            </div>
            <ul
              id={listboxId}
              role="listbox"
              aria-label="Suggestions"
              className={styles.listbox}
              hidden={!open}
            >
              {open &&
                suggestions.map((s, i) => (
                  // Options are chosen with the keyboard from the input (aria-activedescendant) or with the mouse.
                  // eslint-disable-next-line jsx-a11y/click-events-have-key-events
                  <li
                    key={`${s.kind}-${s.label}`}
                    id={`${listboxId}-o${i}`}
                    role="option"
                    aria-selected={i === activeIndex}
                    className={styles.option}
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => accept(s)}
                  >
                    <span className={styles.kind}>{s.kind}</span>
                    <span className={styles.optionLabel}>{s.label}</span>
                    {s.detail && <span className={styles.optionDetail}>{s.detail}</span>}
                  </li>
                ))}
            </ul>
          </div>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={busy}
            icon={<Search size={14} aria-hidden="true" />}
          >
            Search
          </Button>
          {(savedSearches || onSaveSearch) && (
            <MenuButton
              label="Saved"
              icon={<Bookmark size={14} aria-hidden="true" />}
              size="lg"
              items={savedItems}
              align="end"
            />
          )}
        </div>
        {showErrors && errors.length > 0 && (
          <div id={errorsId} className={styles.errors} role="alert">
            {errors.slice(0, 5).map((e, i) => (
              <span key={i}>
                {e.message} <span className="mono">(at {e.start + 1})</span>
              </span>
            ))}
          </div>
        )}
      </form>

      <Dialog
        open={saveOpen}
        onClose={() => setSaveOpen(false)}
        title="Save search"
        description={<code>{draft}</code>}
        size="sm"
        footer={
          <>
            <Button onClick={() => setSaveOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              type="submit"
              form={saveFormId}
              disabled={saveName.trim().length === 0}
            >
              Save
            </Button>
          </>
        }
      >
        <form
          id={saveFormId}
          onSubmit={async (e) => {
            e.preventDefault();
            if (saveName.trim().length === 0) return;
            await onSaveSearch?.(saveName.trim(), draft.trim());
            setSaveName('');
            setSaveOpen(false);
          }}
        >
          <Field label="Name">
            <TextInput
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              maxLength={120}
              required
              data-autofocus=""
            />
          </Field>
        </form>
      </Dialog>

      <Dialog
        open={manageOpen}
        onClose={() => setManageOpen(false)}
        title="Saved searches"
        size="md"
      >
        <ul className={styles.savedList}>
          {(savedSearches ?? []).map((s) => (
            <li key={s.id} className={styles.savedItem}>
              <span className={styles.savedText}>
                {s.name}
                <span className={styles.savedQuery}>{s.query}</span>
              </span>
              {onEditSavedSearch && (
                <IconButton
                  label={`Edit saved search ${s.name}`}
                  icon={<Pencil size={14} />}
                  size="sm"
                  onClick={() => {
                    setManageOpen(false);
                    onEditSavedSearch(s.id);
                  }}
                />
              )}
              <IconButton
                label={`Delete saved search ${s.name}`}
                icon={<Trash2 size={14} />}
                size="sm"
                onClick={() => onDeleteSavedSearch?.(s.id)}
              />
            </li>
          ))}
        </ul>
      </Dialog>

      <Dialog open={helpOpen} onClose={() => setHelpOpen(false)} title="Query syntax" size="lg">
        <div className={styles.help}>
          <table>
            <tbody>
              <tr>
                <th scope="row">
                  <code>field:value</code>
                </th>
                <td>Exact match (case-insensitive); text fields match substrings.</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>field:"two words"</code>
                </th>
                <td>Quoted value; escape quotes with a backslash.</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>url.path:/remote/*</code>
                </th>
                <td>Wildcard.</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>source.ip:203.0.113.0/24</code>
                </th>
                <td>CIDR range on address fields.</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>rshoney.novelty:&gt;=0.8</code>
                </th>
                <td>Comparison on numbers and dates (&gt;, &gt;=, &lt;, &lt;=).</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>a b</code>, <code>a OR b</code>
                </th>
                <td>Terms are combined with AND unless OR is written; parentheses group.</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>-field:value</code>, <code>NOT …</code>
                </th>
                <td>Negation.</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>field:*</code>
                </th>
                <td>Field is present.</td>
              </tr>
              <tr>
                <th scope="row">
                  <code>word</code>
                </th>
                <td>Free text across identifiers, addresses, paths and names.</td>
              </tr>
            </tbody>
          </table>
          <table>
            <caption className="visually-hidden">Searchable fields</caption>
            <thead>
              <tr>
                <th scope="col">Field</th>
                <th scope="col">Type</th>
                <th scope="col">Description</th>
              </tr>
            </thead>
            <tbody>
              {fields.map((f) => (
                <tr key={f.name}>
                  <td>
                    <code>{f.name}</code>
                  </td>
                  <td>{f.type}</td>
                  <td>
                    {f.description}
                    {f.values && f.values.length <= 12 ? ` (${f.values.join(', ')})` : ''}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Dialog>
    </div>
  );
}
