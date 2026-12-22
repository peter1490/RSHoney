/**
 * The files of a profile bundle as `uploadProfileBundle` takes them: paths relative to the
 * bundle's folder, contents in base64. The limits are the server's (`BundleLimits`); the server
 * checks the bundle itself.
 */

export const BUNDLE_LIMITS = {
  files: 2_000,
  totalBytes: 24 * 1024 * 1024,
  fileBytes: 16 * 1024 * 1024,
} as const;

export interface BundleFile {
  path: string;
  file: File;
}

/** Path of a chosen file inside the bundle: a folder upload names the folder first. */
export function bundlePath(file: { name: string; webkitRelativePath?: string }): string {
  const relative = file.webkitRelativePath ?? '';
  const at = relative.indexOf('/');
  return at >= 0 ? relative.slice(at + 1) : file.name;
}

export function bundleFiles(files: readonly File[]): BundleFile[] {
  return files.map((file) => ({ path: bundlePath(file), file }));
}

export function totalSize(files: readonly BundleFile[]): number {
  return files.reduce((sum, f) => sum + f.file.size, 0);
}

/** Why the server would refuse these files for their size or number, or `null`. */
export function overLimit(files: readonly BundleFile[]): string | null {
  if (files.length > BUNDLE_LIMITS.files) return 'More than 2,000 files';
  const big = files.find((f) => f.file.size > BUNDLE_LIMITS.fileBytes);
  if (big) return `${big.path} is over 16 MiB`;
  if (totalSize(files) > BUNDLE_LIMITS.totalBytes) return 'The files are over 24 MiB in total';
  return null;
}

export async function sha256Hex(file: Blob): Promise<string> {
  const data = new Uint8Array(await file.arrayBuffer());
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  return [...digest].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function base64(file: Blob): Promise<string> {
  const data = new Uint8Array(await file.arrayBuffer());
  let binary = '';
  // In chunks: a call takes a limited number of arguments.
  for (let i = 0; i < data.length; i += 0x8000)
    binary += String.fromCharCode(...data.subarray(i, i + 0x8000));
  return btoa(binary);
}

export async function bundleBody(files: readonly BundleFile[]): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const f of files) out[f.path] = await base64(f.file);
  return out;
}
