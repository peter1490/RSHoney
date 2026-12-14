import { forwardRef, type SelectHTMLAttributes } from 'react';
import { cx } from './Button';
import styles from './Input.module.css';

export interface SelectOption<V extends string = string> {
  value: V;
  label: string;
  disabled?: boolean;
}

export interface SelectProps<V extends string = string> extends Omit<
  SelectHTMLAttributes<HTMLSelectElement>,
  'size' | 'onChange' | 'value'
> {
  options: readonly SelectOption<V>[];
  value: V;
  onChange: (value: V) => void;
  size?: 'sm' | 'md';
}

/**
 * Native <select>: fully keyboard- and screen-reader-accessible, and fast with long lists.
 * Use inside <Field> for a visible label, or pass aria-label.
 */
function SelectInner<V extends string>(
  { options, value, onChange, size = 'md', className, ...rest }: SelectProps<V>,
  ref: React.ForwardedRef<HTMLSelectElement>,
) {
  return (
    <select
      ref={ref}
      className={cx(styles.control, size === 'sm' && styles.sm, className)}
      value={value}
      onChange={(e) => onChange(e.target.value as V)}
      {...rest}
    >
      {options.map((o) => (
        <option key={o.value} value={o.value} disabled={o.disabled}>
          {o.label}
        </option>
      ))}
    </select>
  );
}

export const Select = forwardRef(SelectInner) as <V extends string = string>(
  props: SelectProps<V> & { ref?: React.Ref<HTMLSelectElement> },
) => ReturnType<typeof SelectInner>;
