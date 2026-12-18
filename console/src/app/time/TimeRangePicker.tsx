import { CalendarRange, Check, RefreshCw } from 'lucide-react';
import { useState } from 'react';
import {
  Button,
  Dialog,
  Field,
  IconButton,
  MenuButton,
  TextInput,
  type MenuEntry,
} from '@/components';
import { RANGE_LABEL, RANGE_PRESETS } from '@/lib/time';
import { useTimeRange } from './TimeProvider';

/** `YYYY-MM-DDTHH:MM` in UTC, for datetime-local inputs (the console shows UTC everywhere). */
function toInput(ms: number): string {
  return new Date(ms).toISOString().slice(0, 16);
}

function fromInput(value: string): number {
  return Date.parse(`${value}:00Z`);
}

/** Global time-range control: presets, a custom absolute range (UTC) and Refresh. */
export function TimeRangePicker() {
  const { spec, range, setSpec, refresh } = useTimeRange();
  const [open, setOpen] = useState(false);
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [error, setError] = useState<string | null>(null);

  const openCustom = () => {
    setFrom(toInput(range.from));
    setTo(toInput(range.to));
    setError(null);
    setOpen(true);
  };

  const apply = () => {
    const f = fromInput(from);
    const t = fromInput(to);
    if (!Number.isFinite(f) || !Number.isFinite(t)) return setError('Enter both dates.');
    if (f >= t) return setError('The start must be before the end.');
    setSpec({ from: new Date(f).toISOString(), to: new Date(t).toISOString() });
    setOpen(false);
  };

  const mark = (on: boolean) =>
    on ? (
      <Check size={14} aria-hidden="true" />
    ) : (
      <span style={{ display: 'inline-block', width: 14 }} />
    );
  const current = <span className="visually-hidden"> (current)</span>;
  const custom = !('preset' in spec);
  const items: MenuEntry[] = [
    ...RANGE_PRESETS.map((p): MenuEntry => {
      const on = 'preset' in spec && spec.preset === p;
      return {
        id: p,
        icon: mark(on),
        label: (
          <>
            {RANGE_LABEL[p]}
            {on && current}
          </>
        ),
        onSelect: () => setSpec({ preset: p }),
      };
    }),
    { type: 'separator', id: 'sep' },
    {
      id: 'custom',
      icon: mark(custom),
      label: <>Custom range (UTC)…{custom && current}</>,
      onSelect: openCustom,
    },
  ];

  return (
    <>
      <MenuButton
        label={range.label}
        ariaLabel={`Time range: ${range.label}`}
        icon={<CalendarRange size={14} aria-hidden="true" />}
        items={items}
        size="sm"
        align="end"
      />
      <IconButton
        size="sm"
        variant="ghost"
        label="Refresh (move the range to now)"
        icon={<RefreshCw size={14} />}
        onClick={refresh}
      />
      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        title="Custom time range"
        description="Times are in UTC."
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" type="submit" form="rsh-time-range-form">
              Apply
            </Button>
          </>
        }
      >
        <form
          id="rsh-time-range-form"
          onSubmit={(e) => {
            e.preventDefault();
            apply();
          }}
          style={{ display: 'grid', gap: 'var(--space-5)' }}
        >
          <Field label="From (UTC)">
            <TextInput
              type="datetime-local"
              value={from}
              onChange={(e) => setFrom(e.target.value)}
              required
              data-autofocus
            />
          </Field>
          <Field label="To (UTC)" error={error ?? undefined}>
            <TextInput
              type="datetime-local"
              value={to}
              onChange={(e) => setTo(e.target.value)}
              required
            />
          </Field>
        </form>
      </Dialog>
    </>
  );
}
