import { describe, expect, it } from 'vitest';
import { parseHttpMessage } from '@/lib/http';
import { sha256Hex } from '@/lib/sha256';
import { createMockApi } from './mockApi';

const NOW = Date.parse('2026-12-14T12:00:00Z');
const DAY = 86_400_000;
const all = { from: NOW - 90 * DAY, to: NOW + 1 };

function api(seed = 7) {
  return createMockApi({ seed, now: NOW, sessionCount: 4000 });
}

describe('mock API', () => {
  it('is deterministic for a seed and differs across seeds', async () => {
    const a = await api(7).searchSessions({ query: '', ...all, limit: 50, includeCollapsed: true });
    const b = await api(7).searchSessions({ query: '', ...all, limit: 50, includeCollapsed: true });
    const c = await api(8).searchSessions({ query: '', ...all, limit: 50, includeCollapsed: true });
    expect(a.rows.map((r) => r.id)).toEqual(b.rows.map((r) => r.id));
    expect(a.rows.map((r) => r.id)).not.toEqual(c.rows.map((r) => r.id));
    const first = a.rows[0]!.id;
    expect(await api(7).getSession(first)).toEqual(await api(7).getSession(first));
  });

  it('uses documentation address ranges only', async () => {
    const m = api();
    const { rows } = await m.searchSessions({
      query: '',
      ...all,
      limit: 100_000,
      includeCollapsed: true,
    });
    const doc = /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:)/;
    for (const s of rows) {
      expect(s.source.ip).toMatch(doc);
      expect(s.destination.ip).toMatch(doc);
    }
    for (const d of await m.listDecoys()) {
      expect(d.address).toMatch(doc);
      expect(d.hostname.endsWith('.example')).toBe(true);
    }
  });

  it('keeps sessions inside the window, sorted, and collapses known scanners by default', async () => {
    const m = api();
    const w = { from: NOW - 7 * DAY, to: NOW };
    const r = await m.searchSessions({ query: '', ...w });
    expect(r.rows.length).toBeGreaterThan(0);
    expect(r.collapsed).toBeGreaterThan(0);
    for (const s of r.rows) {
      const t = Date.parse(s.startedAt);
      expect(t).toBeGreaterThanOrEqual(w.from);
      expect(t).toBeLessThan(w.to);
      expect(['research_scanner', 'own_tooling']).not.toContain(s.sourceClass);
    }
    const times = r.rows.map((s) => s.startedAt);
    expect([...times].sort().reverse()).toEqual(times);
    const withScanners = await m.searchSessions({ query: '', ...w, includeCollapsed: true });
    expect(withScanners.total).toBe(r.total + r.collapsed);
  });

  it('filters with the query language and sorts server-side', async () => {
    const m = api();
    const r = await m.searchSessions({ query: 'rshoney.severity:critical', ...all });
    expect(r.rows.every((s) => s.severity === 'critical')).toBe(true);
    expect(r.rows.every((s) => s.decoy.exposure === 'internal')).toBe(true);
    const sorted = await m.searchSessions({
      query: '',
      ...all,
      sort: { field: 'rshoney.transactions', direction: 'desc' },
      limit: 20,
    });
    const counts = sorted.rows.map((s) => s.transactionCount);
    expect([...counts].sort((a, b) => b - a)).toEqual(counts);
    const bad = await m.searchSessions({ query: 'nope:1', ...all });
    expect(bad.rows).toEqual([]);
    expect(bad.errors[0]?.message).toContain('Unknown field');
  });

  it('builds session details consistent with the summary', async () => {
    const m = api();
    const { rows } = await m.searchSessions({
      query: 'rshoney.interactive:true',
      ...all,
      limit: 3,
    });
    expect(rows.length).toBeGreaterThan(0);
    for (const s of rows) {
      const d = await m.getSession(s.id);
      expect(d.transactions).toHaveLength(s.transactionCount);
      expect(d.credentials).toHaveLength(s.credentialCount);
      expect(d.artifacts).toHaveLength(s.artifactCount);
      expect(d.terminal?.length).toBeGreaterThan(0);
      for (const tx of d.transactions) {
        expect(tx.event.rshoney.session.id).toBe(s.id);
        expect(tx.event.source.ip).toBe(s.source.ip);
        const req = await m.getObject(tx.request!.sha256);
        expect(sha256Hex(req)).toBe(tx.request!.sha256);
        expect(tx.event.rshoney.capture.request_sha256).toBe(tx.request!.sha256);
      }
      const pcap = await m.getObject(d.evidence.pcap.sha256);
      expect(new DataView(pcap.buffer, pcap.byteOffset).getUint32(0, true)).toBe(0xa1b2c3d4);
    }
  });

  it('produces parseable HTTP exchanges with masked credentials', async () => {
    const m = api();
    const { rows } = await m.searchSessions({
      query: 'network.protocol:http rshoney.credentials:>0',
      ...all,
      limit: 1,
    });
    const d = await m.getSession(rows[0]!.id);
    const login = d.transactions.find((t) => t.markers.credential)!;
    const raw = await m.getObject(login.request!.sha256);
    const msg = parseHttpMessage(raw);
    expect(msg.kind).toBe('request');
    expect(new TextDecoder().decode(raw)).toMatch(/password=\*{6,14}/);
    const res = parseHttpMessage(await m.getObject(login.response!.sha256));
    expect(res.headers.some((h) => h.name === 'X-Mock-Data')).toBe(true);
  });

  it('marks degraded transactions and keeps the reference answer', async () => {
    const m = api();
    const { rows } = await m.searchSessions({
      query: 'rshoney.response.fidelity:degraded network.protocol:http',
      ...all,
      limit: 5,
    });
    expect(rows.length).toBeGreaterThan(0);
    const d = await m.getSession(rows[0]!.id);
    const degraded = d.transactions.filter((t) => t.event.rshoney.response.fidelity === 'degraded');
    expect(degraded).toHaveLength(rows[0]!.degradedCount);
    expect(degraded[0]!.referenceResponse).not.toBeNull();
  });

  it('computes an overview consistent with search', async () => {
    const m = api();
    const w = { from: NOW - 30 * DAY, to: NOW };
    const o = await m.getOverview(w);
    const r = await m.searchSessions({ query: '', ...w, limit: 1 });
    expect(o.totals.sessions.current).toBe(r.total);
    const plotted = o.sessionsByProduct.points.reduce(
      (n, p) => n + Object.values(p.values).reduce((a, b) => a + b, 0),
      0,
    );
    expect(plotted).toBe(r.total);
    expect(o.techniques.tactics.length).toBeGreaterThan(10);
    expect(o.decoyHealth.total).toBe((await m.listDecoys()).length);
  });

  it('serves artifacts whose hashes match their bytes', async () => {
    const m = api();
    const list = await m.listArtifacts();
    expect(list.length).toBeGreaterThan(0);
    const a = list[0]!;
    expect(sha256Hex(await m.getObject(a.sha256))).toBe(a.sha256);
    expect((await m.getArtifact(a.sha256)).sessionCount).toBe(a.sessionCount);
  });

  it('manages saved searches and global search', async () => {
    const m = api();
    const before = await m.listSavedSearches('sessions');
    const saved = await m.createSavedSearch({
      scope: 'sessions',
      name: 'Mine',
      query: 'source.ip:203.0.113.0/24',
    });
    expect(await m.listSavedSearches('sessions')).toHaveLength(before.length + 1);
    await m.deleteSavedSearch(saved.id);
    expect(await m.listSavedSearches('sessions')).toHaveLength(before.length);
    const hits = await m.globalSearch('CVE-2024');
    expect(hits.some((h) => h.kind === 'vulnerability')).toBe(true);
    await expect(m.getSession('ses_missing')).rejects.toMatchObject({ status: 404 });
  });

  it('generates 100k sessions in reasonable time', async () => {
    const t0 = performance.now();
    const m = createMockApi({ seed: 1, now: NOW, sessionCount: 100_000 });
    const r = await m.searchSessions({ query: '', ...all, limit: 100_000, includeCollapsed: true });
    expect(r.rows).toHaveLength(100_000);
    expect(performance.now() - t0).toBeLessThan(8000);
  });
});
