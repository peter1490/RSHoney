import { Plus, Trash2 } from 'lucide-react';
import { Button, IconButton } from './Button';
import { Field, TextInput } from './Input';
import styles from './Shared.module.css';

export interface ListEditorProps {
  /** Singular noun of one entry ("Domain"): the legend is its plural, entries are numbered. */
  label: string;
  items: readonly string[];
  onChange: (items: string[]) => void;
  placeholder?: string;
  /** A problem with the whole list, shown under the legend. */
  error?: string;
  /** DOM id of that problem (a caller may move focus to it). */
  errorId?: string;
  /** A problem with one entry, shown under its input. */
  itemError?: (index: number) => string | undefined;
  /** DOM id of one entry's input. */
  itemId?: (index: number) => string;
  /** Monospaced inputs (addresses, names). */
  mono?: boolean;
}

/**
 * An editable list of short strings: one labelled input per entry, a remove button per entry and
 * "Add". Every control has an accessible name that includes the entry's number.
 */
export function ListEditor({
  label,
  items,
  onChange,
  placeholder,
  error,
  errorId,
  itemError,
  itemId,
  mono = true,
}: ListEditorProps) {
  return (
    <fieldset className={styles.fieldset}>
      <legend>{label}s</legend>
      {error && (
        <p className={styles.danger} id={errorId} tabIndex={-1}>
          {error}
        </p>
      )}
      {items.map((v, i) => (
        <div key={i} className={styles.listRow}>
          <Field label={`${label} ${i + 1}`} error={itemError?.(i)}>
            <TextInput
              id={itemId?.(i)}
              mono={mono}
              value={v}
              placeholder={placeholder}
              onChange={(e) => onChange(items.map((x, k) => (k === i ? e.target.value : x)))}
            />
          </Field>
          <IconButton
            label={`Remove ${label.toLowerCase()} ${i + 1}`}
            icon={<Trash2 size={14} aria-hidden="true" />}
            size="sm"
            onClick={() => onChange(items.filter((_, k) => k !== i))}
          />
        </div>
      ))}
      <div className={styles.row}>
        <Button
          size="sm"
          icon={<Plus size={14} aria-hidden="true" />}
          onClick={() => onChange([...items, ''])}
        >
          Add {label.toLowerCase()}
        </Button>
      </div>
    </fieldset>
  );
}
