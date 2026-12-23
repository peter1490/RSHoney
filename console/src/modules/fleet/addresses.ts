/**
 * Exposure follows the address, not the class (`is_internal_address` in `rsh-core`): a decoy on
 * an address outside the private, unique-local, loopback, link-local and documentation ranges,
 * and outside the organisation's own `internal_ranges`, is Internet-facing whatever its exposure
 * class says. The server decides; this says it before a request is sent.
 */

import type { Decoy, ExposureClass } from '@/api/schemas';
import { isInternetFacing } from './vocab';

/** An address as a number of 32 or 128 bits. */
interface Ip {
  v4: boolean;
  value: bigint;
}

function parseV4(text: string): bigint | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255) return null;
    value = (value << 8n) | BigInt(p);
  }
  return value;
}

function parseV6(text: string): bigint | null {
  let source = text;
  // A trailing dotted part is the last 32 bits (`::ffff:192.0.2.1`).
  const dotted = /(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(source);
  if (dotted) {
    const v4 = parseV4(dotted[2] ?? '');
    if (v4 === null) return null;
    source = `${dotted[1] ?? ''}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = source.split('::');
  if (halves.length > 2) return null;
  const groups = (h: string) => (h === '' ? [] : h.split(':'));
  const head = groups(halves[0] ?? '');
  const tail = halves.length === 2 ? groups(halves[1] ?? '') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const all = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  let value = 0n;
  for (const g of all) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    value = (value << 16n) | BigInt(`0x${g}`);
  }
  return value;
}

export function parseIp(text: string): Ip | null {
  const t = text.trim();
  if (t.includes(':')) {
    const value = parseV6(t);
    if (value === null) return null;
    // An IPv4-mapped address is the IPv4 address it names.
    return value >> 32n === 0xffffn
      ? { v4: true, value: value & 0xffffffffn }
      : { v4: false, value };
  }
  const value = parseV4(t);
  return value === null ? null : { v4: true, value };
}

interface Net {
  v4: boolean;
  value: bigint;
  prefix: number;
}

export function parseNet(text: string): Net | null {
  const [address = '', length = '', extra] = text.trim().split('/');
  const ip = parseIp(address);
  if (!ip || extra !== undefined || !/^\d{1,3}$/.test(length)) return null;
  const prefix = Number(length);
  return prefix <= (ip.v4 ? 32 : 128) ? { ...ip, prefix } : null;
}

function contains(net: Net, ip: Ip): boolean {
  if (net.v4 !== ip.v4) return false;
  const shift = BigInt((net.v4 ? 32 : 128) - net.prefix);
  return net.value >> shift === ip.value >> shift;
}

const SPECIAL = [
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '192.0.2.0/24',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
  '2001:db8::/32',
  '3fff::/20',
].map((t) => parseNet(t) as Net);

/**
 * Whether `address` can only be reached from inside. Text that is not an address counts as
 * public: the console never calls something internal that it cannot read.
 */
export function isInternalAddress(address: string, internal: readonly string[]): boolean {
  const ip = parseIp(address);
  if (!ip) return false;
  const listed = internal.map(parseNet).filter((n): n is Net => n !== null);
  return [...SPECIAL, ...listed].some((n) => contains(n, ip));
}

/** The first address that makes a decoy Internet-facing, or null. */
export function publicAddress(
  addresses: readonly string[],
  internal: readonly string[],
): string | null {
  return addresses.find((a) => !isInternalAddress(a, internal)) ?? null;
}

export function facesInternet(
  decoy: { exposure: ExposureClass; addresses: readonly string[] },
  internal: readonly string[],
): boolean {
  return isInternetFacing(decoy.exposure) || publicAddress(decoy.addresses, internal) !== null;
}

/** Whether `next` offers a profile, surface or vulnerability pack that `old` did not. */
function offersMore(old: Decoy, next: Decoy): boolean {
  return next.profiles.some((b) => {
    const was = old.profiles.find((w) => w.profile === b.profile);
    if (!was) return true;
    return (
      (b.vuln_packs ?? []).some((p) => !(was.vuln_packs ?? []).includes(p)) ||
      (b.surfaces ?? []).some(
        (s) =>
          !(was.surfaces ?? []).some(
            (w) => w.port === s.port && w.transport === s.transport && w.protocol === s.protocol,
          ),
      )
    );
  });
}

/**
 * Whether a change needs the two persons of `decoy.exposure`: the result is Internet-facing and
 * the change makes it so or widens it (`needs_exposure_approval`).
 */
export function needsExposureApproval(
  old: Decoy,
  next: Decoy,
  internal: readonly string[],
): boolean {
  if (!facesInternet(next, internal)) return false;
  return (
    (next.exposure !== old.exposure && isInternetFacing(next.exposure)) ||
    !facesInternet(old, internal) ||
    next.addresses.some((a) => !old.addresses.includes(a)) ||
    next.sensor_group !== old.sensor_group ||
    offersMore(old, next)
  );
}
