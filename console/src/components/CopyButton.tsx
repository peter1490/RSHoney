import { Check, Copy } from 'lucide-react';
import { useEffect, useState } from 'react';
import { copyText } from '@/lib/export';
import { Button, IconButton, type ButtonSize } from './Button';

export interface CopyButtonProps {
  /** Text to copy, or a function producing it (for large values computed on demand). */
  value: string | (() => string);
  label?: string;
  iconOnly?: boolean;
  size?: ButtonSize;
}

/** Copies to the clipboard and confirms for a moment; announces the result to screen readers. */
export function CopyButton({
  value,
  label = 'Copy',
  iconOnly = true,
  size = 'sm',
}: CopyButtonProps) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  useEffect(() => {
    if (state === 'idle') return;
    const t = setTimeout(() => setState('idle'), 1500);
    return () => clearTimeout(t);
  }, [state]);
  const onClick = async () => {
    const ok = await copyText(typeof value === 'function' ? value() : value);
    setState(ok ? 'copied' : 'failed');
  };
  const icon =
    state === 'copied' ? (
      <Check size={13} aria-hidden="true" />
    ) : (
      <Copy size={13} aria-hidden="true" />
    );
  const text = state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : label;
  return (
    <>
      {iconOnly ? (
        <IconButton label={text} icon={icon} size={size} onClick={onClick} />
      ) : (
        <Button size={size} icon={icon} onClick={onClick}>
          {text}
        </Button>
      )}
      <span className="visually-hidden" aria-live="polite">
        {state === 'copied' ? 'Copied to clipboard' : state === 'failed' ? 'Copy failed' : ''}
      </span>
    </>
  );
}
