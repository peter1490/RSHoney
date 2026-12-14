import { cx } from './Button';
import styles from './Skeleton.module.css';

export interface SkeletonProps {
  width?: number | string;
  height?: number | string;
  radius?: number | string;
  block?: boolean;
  className?: string;
}

/** Placeholder with the size of the content it stands for, so that loading never shifts layout. */
export function Skeleton({ width = '100%', height = 14, radius, block, className }: SkeletonProps) {
  return (
    <span
      aria-hidden="true"
      className={cx(styles.skeleton, block && styles.block, className)}
      style={{ width, height, borderRadius: radius }}
    />
  );
}

export function SkeletonText({
  lines = 3,
  lineHeight = 12,
}: {
  lines?: number;
  lineHeight?: number;
}) {
  return (
    <span className={styles.lines} aria-hidden="true">
      {Array.from({ length: lines }, (_, i) => (
        <Skeleton
          key={i}
          block
          height={lineHeight}
          width={i === lines - 1 && lines > 1 ? '60%' : '100%'}
        />
      ))}
    </span>
  );
}
