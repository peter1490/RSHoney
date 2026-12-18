/**
 * Indicators taken from captured content (sessions, artifacts), for the cross-module pushes of
 * docs/05 W1 and W6: source addresses, second-stage URLs and their hosts, file hashes. Values are
 * attacker-controlled text: they are parsed (never fetched), bounded, and only ever handed on as
 * data (a link built with `paths`, a feed entry the API checks again).
 */

import type { IndicatorKind } from '@/api/schemas';

/** An indicator ready to be pushed (`paths.publishIndicators`). */
export interface Indicator {
  kind: IndicatorKind;
  value: string;
}

/** Longest value kept (a URL); longer values are dropped rather than cut. */
export const MAX_INDICATOR_LENGTH = 2048;

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^[0-9a-f:]+(%[0-9a-z._~-]+)?$/i;
const HEX = /^[0-9a-f]+$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/i;

/** True for a literal IPv4 or IPv6 address (no brackets, no port). */
export function isIpAddress(value: string): boolean {
  if (IPV4.test(value)) return true;
  return value.includes(':') && value.length <= 64 && IPV6.test(value);
}

/** True for something shaped like a DNS name (letters, digits, hyphens, at least one dot). */
export function isDomainName(value: string): boolean {
  return DOMAIN.test(value);
}

/** A file digest of a known length (MD5, SHA-1, SHA-256, SHA-512), lower-cased; else null. */
export function fileHashOf(value: string): string | null {
  const v = value.trim();
  if (!HEX.test(v)) return null;
  return [32, 40, 64, 128].includes(v.length) ? v.toLowerCase() : null;
}

/**
 * The host of a URL taken from captured content, as an address or a domain indicator. The URL is
 * only parsed, never requested; user information is ignored.
 */
export function hostIndicatorOf(url: string): Indicator | null {
  if (url.length > MAX_INDICATOR_LENGTH) return null;
  let host: string;
  try {
    host = new URL(url).hostname;
  } catch {
    return null;
  }
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (!host) return null;
  if (isIpAddress(host)) return { kind: 'address', value: host };
  if (isDomainName(host)) return { kind: 'domain', value: host.toLowerCase() };
  return null;
}

/** A URL indicator when the text parses as an absolute http(s) or ftp URL. */
export function urlIndicatorOf(url: string): Indicator | null {
  const v = url.trim();
  if (v.length === 0 || v.length > MAX_INDICATOR_LENGTH) return null;
  try {
    const u = new URL(v);
    if (!['http:', 'https:', 'ftp:'].includes(u.protocol)) return null;
  } catch {
    return null;
  }
  return { kind: 'url', value: v };
}

/**
 * Maps an indicator extracted by the malware analysis (`ArtifactIndicator.kind`: `ipv4`, `ipv6`,
 * `domain`, `url`, `hash`…) to a feed indicator; kinds a feed cannot carry give null.
 */
export function indicatorFromAnalysis(kind: string, value: string): Indicator | null {
  const k = kind.toLowerCase();
  const v = value.trim();
  if (v.length === 0 || v.length > MAX_INDICATOR_LENGTH) return null;
  if (k === 'ipv4' || k === 'ipv6' || k === 'ip' || k === 'address')
    return isIpAddress(v) ? { kind: 'address', value: v } : null;
  if (k === 'cidr' || k === 'network')
    return /^[0-9a-f.:]+\/\d{1,3}$/i.test(v) ? { kind: 'network', value: v } : null;
  if (k === 'domain' || k === 'hostname' || k === 'fqdn')
    return isDomainName(v) ? { kind: 'domain', value: v.toLowerCase() } : null;
  if (k === 'url' || k === 'uri') return urlIndicatorOf(v);
  if (k === 'hash' || k === 'sha256' || k === 'sha1' || k === 'md5' || k === 'file_hash') {
    const h = fileHashOf(v);
    return h ? { kind: 'file_hash', value: h } : null;
  }
  return null;
}

/** A destination seen by a sandbox or a fetch: an address or a domain indicator. */
export function destinationIndicatorOf(destination: string): Indicator | null {
  const v = destination.trim();
  if (isIpAddress(v)) return { kind: 'address', value: v };
  if (isDomainName(v)) return { kind: 'domain', value: v.toLowerCase() };
  return null;
}

/** Indicators without duplicates (same kind and value), in first-seen order, at most `max`. */
export function uniqueIndicators(list: Iterable<Indicator | null>, max = 100): Indicator[] {
  const seen = new Set<string>();
  const out: Indicator[] = [];
  for (const i of list) {
    if (!i) continue;
    const key = `${i.kind}\u0000${i.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(i);
    if (out.length >= max) break;
  }
  return out;
}

export const INDICATOR_KIND_LABEL: Record<IndicatorKind, string> = {
  address: 'Address',
  network: 'Network',
  url: 'URL',
  domain: 'Domain',
  file_hash: 'File hash',
  client_fingerprint: 'Client fingerprint',
};
