import type { ReplayFrame, Withheld } from '@/api/schemas';
import { fromBase64 } from '@/lib/bytes';

/** Request (client → decoy) and response bytes of one HTTP transaction. */
export interface FramePair {
  request: Uint8Array | null;
  response: Uint8Array | null;
  /** Whether the replay cut either side short. */
  truncated: boolean;
  /** Why the server withholds a side from this caller (its bytes are then `null`). */
  withheld?: Withheld;
}

function decode(frame: ReplayFrame): Uint8Array {
  return fromBase64(frame.data_b64) ?? new Uint8Array();
}

/** HTTP frames of a session replay grouped by transaction (the first frame of each side wins). */
export function httpFramesByTransaction(frames: readonly ReplayFrame[]): Map<string, FramePair> {
  const out = new Map<string, FramePair>();
  for (const f of frames) {
    if (f.kind !== 'http' || !f.transaction) continue;
    const pair = out.get(f.transaction) ?? { request: null, response: null, truncated: false };
    if (f.withheld) pair.withheld ??= f.withheld;
    else if (f.direction === 'client_to_server') pair.request ??= decode(f);
    else pair.response ??= decode(f);
    pair.truncated ||= f.truncated;
    out.set(f.transaction, pair);
  }
  return out;
}

/** Request and response bytes of one transaction, or null when the replay has none. */
export function framesOfTransaction(
  frames: readonly ReplayFrame[],
  transaction: string,
): FramePair | null {
  return httpFramesByTransaction(frames).get(transaction) ?? null;
}
