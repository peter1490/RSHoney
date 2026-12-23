/**
 * Why the server withholds recorded bytes from a caller without `credentials.cleartext`
 * (`withheld`), in words. The metadata is served; the bytes, and every part of them, are not.
 */

import type { Withheld } from '@/api/schemas';

const WHY: Record<Withheld, string> = {
  credential: 'it holds, or may hold, a credential',
  credential_session: 'it records a session in which a credential was sent',
  recording_unreadable: 'the recording’s manifest cannot be read, so what it holds is not known',
  owner_unknown: 'no session can be found for this capture, so what it holds is not known',
};

export function withheldText(reason: Withheld): string {
  const why = Object.hasOwn(WHY, reason) ? WHY[reason] : 'the server says so';
  return `Withheld: ${why}. Reading it takes the right to read clear passwords (credentials.cleartext), and each read is recorded.`;
}
