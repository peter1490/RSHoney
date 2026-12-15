/**
 * Table export. CSV follows RFC 4180 and neutralises spreadsheet formulas: attacker-controlled
 * values such as `=HYPERLINK(...)` or `@SUM(...)` must not execute when an analyst opens the file.
 */

export type ExportCell = string | number | boolean | null | undefined | Date | readonly unknown[];

const FORMULA_START = /^[=+\-@\t\r]/;

export function csvEscape(value: ExportCell): string {
  if (value === null || value === undefined) return '';
  let s: string;
  if (value instanceof Date) s = value.toISOString();
  else if (Array.isArray(value)) s = value.map((v) => String(v)).join('; ');
  else s = String(value);
  if (typeof value === 'string' && FORMULA_START.test(s)) s = `'${s}`;
  if (/[",\r\n]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}

export function toCsv(
  headers: readonly string[],
  rows: readonly (readonly ExportCell[])[],
): string {
  const lines = [headers.map((h) => csvEscape(h)).join(',')];
  for (const row of rows) lines.push(row.map(csvEscape).join(','));
  return lines.join('\r\n') + '\r\n';
}

export function toJson(value: unknown): string {
  return JSON.stringify(
    value,
    (_k, v: unknown) => (v instanceof Uint8Array ? Array.from(v) : v),
    2,
  );
}

/**
 * Saves text the console produced itself (a table export of the rows on screen) as a file.
 * Text only: captured bytes never reach the browser as a file except through the API's
 * download operations (`useDownload`).
 */
export function downloadFile(fileName: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = safeFileName(fileName);
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** File names derived from data are sanitised. */
export function safeFileName(name: string): string {
  const cleaned = name.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '');
  return cleaned.slice(0, 120) || 'export';
}

/** Copies text to the clipboard; resolves false when the browser refuses. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to the legacy path
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}
