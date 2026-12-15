/** Builders for the common list parameters (time range, sort), so pages never format them by hand. */

/** `from` and `to` (RFC 3339) of a time range in epoch milliseconds. */
export function rangeParams(range: { from: number; to: number }): { from: string; to: string } {
  return { from: new Date(range.from).toISOString(), to: new Date(range.to).toISOString() };
}

/** `sort` of the list grammar: `field` or `-field`. */
export function sortParam(
  sort: { id: string; desc: boolean } | null | undefined,
): string | undefined {
  if (!sort) return undefined;
  return `${sort.desc ? '-' : ''}${sort.id}`;
}
