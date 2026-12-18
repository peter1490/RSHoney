import { ChevronLeft, ChevronRight } from 'lucide-react';
import styles from './Pagination.module.css';

export interface PaginationProps {
  /** Current page, starting at 1. */
  page: number;
  pageCount: number;
  onPageChange: (page: number) => void;
  /** Pages shown on each side of the current one. */
  siblings?: number;
  label?: string;
}

/** Page numbers to show, with null for an ellipsis. */
export function pageItems(page: number, pageCount: number, siblings = 1): (number | null)[] {
  if (pageCount <= 0) return [];
  const items: (number | null)[] = [];
  const start = Math.max(2, page - siblings);
  const end = Math.min(pageCount - 1, page + siblings);
  items.push(1);
  if (start > 2) items.push(start === 3 ? 2 : null);
  for (let p = start; p <= end; p++) items.push(p);
  if (end < pageCount - 1) items.push(end === pageCount - 2 ? pageCount - 1 : null);
  if (pageCount > 1) items.push(pageCount);
  return items;
}

/** For lists served page by page. Large result sets use the virtualised DataTable instead. */
export function Pagination({
  page,
  pageCount,
  onPageChange,
  siblings = 1,
  label = 'Pagination',
}: PaginationProps) {
  const current = Math.min(Math.max(1, page), Math.max(1, pageCount));
  return (
    <nav aria-label={label} className={styles.nav}>
      <button
        type="button"
        className={styles.page}
        onClick={() => onPageChange(current - 1)}
        disabled={current <= 1}
        aria-label="Previous page"
      >
        <ChevronLeft size={14} aria-hidden="true" />
      </button>
      <ul className={styles.list}>
        {pageItems(current, pageCount, siblings).map((p, i) =>
          p === null ? (
            <li key={`e${i}`} className={styles.ellipsis} aria-hidden="true">
              …
            </li>
          ) : (
            <li key={p}>
              <button
                type="button"
                className={styles.page}
                aria-current={p === current ? 'page' : undefined}
                aria-label={`Page ${p}`}
                onClick={() => onPageChange(p)}
              >
                {p}
              </button>
            </li>
          ),
        )}
      </ul>
      <button
        type="button"
        className={styles.page}
        onClick={() => onPageChange(current + 1)}
        disabled={current >= pageCount}
        aria-label="Next page"
      >
        <ChevronRight size={14} aria-hidden="true" />
      </button>
    </nav>
  );
}
