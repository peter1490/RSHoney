/** A node's applied generation, with how far behind the published one it is, when both are known. */
export function generationText(
  applied: number | null | undefined,
  published: number | null | undefined,
): string | null {
  if (typeof applied !== 'number') return null;
  const behind = typeof published === 'number' ? published - applied : 0;
  return behind > 0 ? `${applied} (${behind} behind ${String(published)})` : String(applied);
}
