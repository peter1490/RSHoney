import { sha256Hex } from '@/lib/sha256';
import type { ObjectRef } from '../types';

/**
 * Content-addressed byte store for the mock, bounded in total size. Evicted objects can be
 * regenerated: the store remembers which session produced each hash.
 */
export class ObjectStore {
  private readonly objects = new Map<string, Uint8Array>();
  private readonly owners = new Map<string, string>();
  private total = 0;

  private readonly limitBytes: number;

  constructor(limitBytes = 96 * 1024 * 1024) {
    this.limitBytes = limitBytes;
  }

  put(bytes: Uint8Array, owner: string | null, contentType?: string, name?: string): ObjectRef {
    const sha256 = sha256Hex(bytes);
    if (!this.objects.has(sha256)) {
      this.objects.set(sha256, bytes);
      this.total += bytes.length;
      this.evict();
    }
    if (owner && !this.owners.has(sha256)) this.owners.set(sha256, owner);
    const ref: ObjectRef = { sha256, size: bytes.length };
    if (contentType) ref.contentType = contentType;
    if (name) ref.name = name;
    return ref;
  }

  get(sha256: string): Uint8Array | undefined {
    return this.objects.get(sha256);
  }

  owner(sha256: string): string | undefined {
    return this.owners.get(sha256);
  }

  private evict(): void {
    for (const [key, value] of this.objects) {
      if (this.total <= this.limitBytes) break;
      this.objects.delete(key);
      this.total -= value.length;
    }
  }
}
