/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Builders for illustrative wire bytes shown by the mock: HTTP/1.1 messages, SSH and SMB2-shaped
 * binary frames, and a libpcap capture. Every response carries `X-Mock-Data: illustrative` so the
 * bytes can never be mistaken for a capture. Nothing here is a product profile.
 */

import { concatBytes, utf8 } from '@/lib/bytes';
import type { Rng } from '@/lib/random';

export function httpRequest(
  method: string,
  target: string,
  host: string,
  userAgent: string,
  extra: readonly (readonly [string, string])[] = [],
  body: Uint8Array | string = new Uint8Array(),
): Uint8Array {
  const b = typeof body === 'string' ? utf8(body) : body;
  const headers: [string, string][] = [
    ['Host', host],
    ['User-Agent', userAgent],
    ['Accept', '*/*'],
    ...extra.map(([k, v]) => [k, v] as [string, string]),
  ];
  if (b.length > 0 || method === 'POST') headers.push(['Content-Length', String(b.length)]);
  headers.push(['Connection', 'close']);
  const head = `${method} ${target} HTTP/1.1\r\n${headers.map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`;
  return concatBytes(utf8(head), b);
}

export function httpResponse(
  status: number,
  reason: string,
  contentType: string,
  body: Uint8Array | string,
  date: number,
  extra: readonly (readonly [string, string])[] = [],
): Uint8Array {
  const b = typeof body === 'string' ? utf8(body) : body;
  const headers: [string, string][] = [
    ['Date', new Date(date).toUTCString()],
    ['Content-Type', contentType],
    ['Content-Length', String(b.length)],
    ...extra.map(([k, v]) => [k, v] as [string, string]),
    ['X-Mock-Data', 'illustrative'],
    ['Connection', 'close'],
  ];
  const head = `HTTP/1.1 ${status} ${reason}\r\n${headers.map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`;
  return concatBytes(utf8(head), b);
}

export function htmlPage(title: string, text: string): string {
  return `<!DOCTYPE html>\n<!-- illustrative mock response, not captured from a reference system -->\n<html>\n<head><title>${title}</title></head>\n<body>\n<h1>${title}</h1>\n<p>${text}</p>\n</body>\n</html>\n`;
}

/** An SSH binary packet (RFC 4253 framing) with the given message number and payload. */
export function sshPacket(rng: Rng, msg: number, payload: Uint8Array): Uint8Array {
  const padLen = 4 + ((8 - ((5 + 1 + payload.length + 4) % 8)) % 8);
  const len = 1 + 1 + payload.length + padLen;
  const out = new Uint8Array(4 + len);
  const view = new DataView(out.buffer);
  view.setUint32(0, len, false);
  out[4] = padLen;
  out[5] = msg;
  out.set(payload, 6);
  out.set(rng.bytes(padLen), 6 + payload.length);
  return out;
}

function nameList(names: string): Uint8Array {
  const b = utf8(names);
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length, false);
  out.set(b, 4);
  return out;
}

/** An SSH_MSG_KEXINIT-shaped packet with illustrative algorithm lists. */
export function sshKexInit(rng: Rng, client: boolean): Uint8Array {
  const lists = client
    ? [
        'curve25519-sha256,diffie-hellman-group14-sha256,ext-info-c',
        'ssh-ed25519,rsa-sha2-512,rsa-sha2-256',
        'aes128-ctr,aes256-ctr,aes128-gcm@openssh.com',
        'aes128-ctr,aes256-ctr,aes128-gcm@openssh.com',
        'hmac-sha2-256,hmac-sha1',
        'hmac-sha2-256,hmac-sha1',
        'none',
        'none',
        '',
        '',
      ]
    : [
        'curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256',
        'rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519',
        'chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com',
        'chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com',
        'umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com',
        'umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com',
        'none,zlib@openssh.com',
        'none,zlib@openssh.com',
        '',
        '',
      ];
  const payload = concatBytes(
    rng.bytes(16),
    ...lists.map(nameList),
    new Uint8Array([0, 0, 0, 0, 0]),
  );
  return sshPacket(rng, 20, payload);
}

function utf16le(text: string): Uint8Array {
  const out = new Uint8Array(text.length * 2);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    out[i * 2] = c & 0xff;
    out[i * 2 + 1] = c >> 8;
  }
  return out;
}

/** An SMB2-shaped frame: NetBIOS length, 64-byte header, then a payload with a UTF-16 string. */
export function smb2Frame(
  rng: Rng,
  command: number,
  messageId: number,
  text: string,
  response: boolean,
  extra = 0,
): Uint8Array {
  const header = new Uint8Array(64);
  header.set([0xfe, 0x53, 0x4d, 0x42], 0);
  const hv = new DataView(header.buffer);
  hv.setUint16(4, 64, true);
  hv.setUint16(12, command, true);
  hv.setUint32(16, response ? 1 : 0, true);
  hv.setUint32(24, messageId, true);
  header.set(rng.bytes(8), 40);
  const body = concatBytes(
    new Uint8Array([0x39, 0x00, 0x00, 0x00]),
    utf16le(text),
    rng.bytes(extra),
  );
  const len = header.length + body.length;
  const nb = new Uint8Array([0x00, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
  return concatBytes(nb, header, body);
}

// --- pcap ----------------------------------------------------------------------------------------

function ipBytes(ip: string): Uint8Array | null {
  if (ip.includes('.')) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255))
      return null;
    return Uint8Array.from(parts);
  }
  const [head, tail] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  groups.forEach((g, i) => {
    const v = parseInt(g || '0', 16) & 0xffff;
    out[i * 2] = v >> 8;
    out[i * 2 + 1] = v & 0xff;
  });
  return out;
}

export interface PcapSegment {
  at: number;
  fromClient: boolean;
  payload: Uint8Array;
}

/** A libpcap file (LINKTYPE_RAW) carrying the segments as TCP payloads. Checksums are left at zero. */
export function buildPcap(
  client: { ip: string; port: number },
  server: { ip: string; port: number },
  segments: PcapSegment[],
): Uint8Array {
  const cip = ipBytes(client.ip) ?? new Uint8Array([192, 0, 2, 1]);
  const sip = ipBytes(server.ip) ?? new Uint8Array([198, 51, 100, 1]);
  const v6 = cip.length === 16 || sip.length === 16;
  const c = v6 && cip.length === 4 ? new Uint8Array(16) : cip;
  const s = v6 && sip.length === 4 ? new Uint8Array(16) : sip;
  const chunks: Uint8Array[] = [];
  const global = new Uint8Array(24);
  const gv = new DataView(global.buffer);
  gv.setUint32(0, 0xa1b2c3d4, true);
  gv.setUint16(4, 2, true);
  gv.setUint16(6, 4, true);
  gv.setUint32(16, 65535, true);
  gv.setUint32(20, 101, true);
  chunks.push(global);
  let seqC = 1000;
  let seqS = 5000;
  for (const seg of segments) {
    for (let off = 0; off < Math.max(1, seg.payload.length); off += 1400) {
      const part = seg.payload.subarray(off, Math.min(seg.payload.length, off + 1400));
      const ipLen = v6 ? 40 : 20;
      const pkt = new Uint8Array(ipLen + 20 + part.length);
      const pv = new DataView(pkt.buffer);
      const src = seg.fromClient ? c : s;
      const dst = seg.fromClient ? s : c;
      if (v6) {
        pv.setUint32(0, 0x60000000, false);
        pv.setUint16(4, 20 + part.length, false);
        pkt[6] = 6;
        pkt[7] = 64;
        pkt.set(src, 8);
        pkt.set(dst, 24);
      } else {
        pkt[0] = 0x45;
        pv.setUint16(2, pkt.length, false);
        pkt[8] = 64;
        pkt[9] = 6;
        pkt.set(src, 12);
        pkt.set(dst, 16);
      }
      const t = ipLen;
      pv.setUint16(t, seg.fromClient ? client.port : server.port, false);
      pv.setUint16(t + 2, seg.fromClient ? server.port : client.port, false);
      pv.setUint32(t + 4, seg.fromClient ? seqC : seqS, false);
      pv.setUint32(t + 8, seg.fromClient ? seqS : seqC, false);
      pkt[t + 12] = 0x50;
      pkt[t + 13] = 0x18;
      pv.setUint16(t + 14, 65535, false);
      pkt.set(part, t + 20);
      if (seg.fromClient) seqC = (seqC + part.length) >>> 0;
      else seqS = (seqS + part.length) >>> 0;
      const rec = new Uint8Array(16);
      const rv = new DataView(rec.buffer);
      rv.setUint32(0, Math.floor(seg.at / 1000), true);
      rv.setUint32(4, (seg.at % 1000) * 1000, true);
      rv.setUint32(8, pkt.length, true);
      rv.setUint32(12, pkt.length, true);
      chunks.push(rec, pkt);
      if (seg.payload.length === 0) break;
    }
  }
  return concatBytes(...chunks);
}
