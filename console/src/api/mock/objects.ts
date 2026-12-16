/**
 * The mock's object store: what `downloadObject` serves, by SHA-256. The API keeps recordings and
 * the packages it produces (evidence packages, report outputs, sample archives, disclosure
 * packages) in one object store; in the mock, each module registers the objects it produces with
 * `ctx.objects.put(digest, …)` when it produces them, and one handler (`serveObject`, answering
 * `downloadObject` for the sessions module) serves them all with the same rules:
 *
 * - access is the operation's declared one (`evidence.download`), checked by the mock transport
 *   before the handler runs;
 * - recordings of the world (packet captures) are served;
 * - captured content (request and response bodies, frames) is never served raw:
 *   `policy_violation`, read it in the session replay or request an encrypted archive;
 * - anything else is `not_found`.
 *
 * Bytes are made when the object is downloaded. Digests are the labels the producing record
 * carries, not hashes of the served bytes (all of it is illustrative mock data).
 */

import { utf8 } from '@/lib/bytes';
import { problem, type MockContext, type MockHandler, type MockRequest } from './kit';
import type { World } from './world';

/** An object a module produced. */
export interface MockObject {
  /** The module that registered it (its folder name). */
  producer: string;
  /** Media type of the bytes. */
  mediaType: string;
  /** The bytes, made at download time (text is encoded as UTF-8). */
  bytes: () => Uint8Array | string;
}

export interface MockObjects {
  /** Registers an object under its digest (a later registration of the digest replaces it). */
  put(sha256: string, object: MockObject): void;
  /** Whether the digest names a registered object. */
  has(sha256: string): boolean;
  /** The registered object of a digest. */
  get(sha256: string): MockObject | undefined;
  /** Digests registered, optionally only those of one producer (tests). */
  digests(producer?: string): string[];
}

const DIGEST = /^[0-9a-f]{64}$/;

export function createObjectStore(): MockObjects {
  const objects = new Map<string, MockObject>();
  return {
    put(sha256, object) {
      if (!DIGEST.test(sha256)) throw new Error(`${object.producer}: "${sha256}" is not a SHA-256`);
      objects.set(sha256, object);
    },
    has: (sha256) => objects.has(sha256),
    get: (sha256) => objects.get(sha256),
    digests: (producer) =>
      [...objects]
        .filter(([, o]) => producer === undefined || o.producer === producer)
        .map(([sha]) => sha),
  };
}

/** Whether a digest is captured content of the world's sessions (bodies, frames), never served. */
function isCapturedContent(world: World, sha256: string): boolean {
  for (const s of world.sessions.slice(0, 200)) {
    const m = world.material(s.summary.id);
    if (m?.detail.links.some((l) => l.sha256 === sha256 && l.kind !== 'capture')) return true;
  }
  return false;
}

function blobOf(bytes: Uint8Array | string): Blob {
  const data = typeof bytes === 'string' ? utf8(bytes) : bytes;
  return new Blob([data as Uint8Array<ArrayBuffer>]);
}

/** The one `downloadObject` handler: registered objects, the world's recordings, nothing raw. */
export const serveObject: MockHandler<'downloadObject'> = (
  req: MockRequest<'downloadObject'>,
  ctx: MockContext,
) => {
  const sha = req.path.sha256;
  const recording = ctx.world.recording(sha);
  if (recording) return { file: blobOf(recording), contentType: 'application/octet-stream' };
  const object = ctx.objects.get(sha);
  if (object) return { file: blobOf(object.bytes()), contentType: object.mediaType };
  if (isCapturedContent(ctx.world, sha))
    problem(
      'policy_violation',
      'captured content is never served raw: read it in the session replay, or request an encrypted archive',
    );
  problem('not_found', 'no such object');
};

/**
 * Bytes of an illustrative package member: a JSON document saying what it stands for. Producers
 * use it when the real member would be a file the mock does not build (a ZIP, a PDF).
 */
export function illustrativeDocument(kind: string, fields: Record<string, unknown>): string {
  return `${JSON.stringify({ ...fields, illustrative: true, kind }, null, 2)}\n`;
}
