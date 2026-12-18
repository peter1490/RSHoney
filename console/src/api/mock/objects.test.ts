import { describe, expect, it } from 'vitest';
import type { CallArgs, OperationId } from '@/api/contract';
import { testRuntime, testWorld, type TestRuntime } from '@/test/utils';
import { createObjectStore } from './objects';

type Loose = (id: OperationId, args?: object) => Promise<{ status: number; body: unknown }>;
const callOf = (rt: TestRuntime) => rt.transport.call as unknown as Loose;

async function download(rt: TestRuntime, sha256: string) {
  return rt.transport.fetchFile(
    'downloadObject',
    { path: { sha256 } } as CallArgs<'downloadObject'>,
    'application/octet-stream',
  );
}

async function failure(p: Promise<unknown>) {
  try {
    await p;
  } catch (e) {
    return e as { status: number; code: string };
  }
  throw new Error('expected a failure');
}

describe('object store', () => {
  it('keeps objects by digest, per producer, and refuses what is not a digest', () => {
    const store = createObjectStore();
    const sha = 'a'.repeat(64);
    store.put(sha, { producer: 'cases', mediaType: 'application/json', bytes: () => '{}' });
    expect(store.has(sha)).toBe(true);
    expect(store.get(sha)?.producer).toBe('cases');
    expect(store.digests('cases')).toEqual([sha]);
    expect(store.digests('reports')).toEqual([]);
    expect(() =>
      store.put('../etc/passwd', { producer: 'x', mediaType: 'text/plain', bytes: () => '' }),
    ).toThrow(/not a SHA-256/);
  });
});

describe('downloadObject serves what every module produces', () => {
  it('serves the members and the manifest of a case evidence package', async () => {
    const rt = testRuntime({ roles: ['analyst'] });
    const call = callOf(rt);
    const cases = (await call('listCases', { query: { limit: 5 } })).body as {
      items: { id: string }[];
    };
    const id = cases.items[0]?.id ?? '';
    const started = (await call('exportCaseEvidence', {
      path: { id },
      body: { reason: 'Handed to legal.' },
    })) as { status: number; body: { id?: string; export_id?: string } };
    expect(started.status).toBe(202);
    const exportId = started.body.id ?? started.body.export_id ?? '';
    // The packager answers "queued" first; the next read is ready.
    await call('getCaseEvidenceExport', { path: { id, export_id: exportId } });
    const ready = (await call('getCaseEvidenceExport', { path: { id, export_id: exportId } }))
      .body as {
      status: { manifest: { files: { name: string; sha256: string }[]; manifest_sha256: string } };
    };
    const { files, manifest_sha256 } = ready.status.manifest;
    expect(files.length).toBeGreaterThan(1);
    for (const f of [...files.map((x) => x.sha256), manifest_sha256]) {
      const file = await download(rt, f);
      expect(file.blob.size).toBeGreaterThan(0);
    }
    const custody = files.find((f) => f.name === 'custody.json');
    const text = await (await download(rt, custody?.sha256 ?? '')).blob.text();
    expect(JSON.parse(text)).toMatchObject({ illustrative: true, kind: 'custody' });
  });

  it('serves report outputs in their format, once rendered', async () => {
    const rt = testRuntime({ roles: ['analyst', 'intel'] });
    const call = callOf(rt);
    const reports = (await call('listReports', { query: { limit: 100 } })).body as {
      items: { id: string; status: { state: string; output?: { sha256: string } | null } }[];
    };
    const ready = reports.items.find((r) => r.status.state === 'ready' && r.status.output);
    const file = await download(rt, ready?.status.output?.sha256 ?? '');
    expect(file.contentType).toBe('text/html');
    expect(await file.blob.text()).toContain('Illustrative report');

    const queued = (await call('createReport', {
      body: { kind: 'weekly_soc_digest', format: 'json' },
    })) as { body: { id: string } };
    const id = queued.body.id;
    const outputOf = async () =>
      (
        (await call('getReport', { path: { id } })).body as {
          status: { state: string; output?: { sha256: string } | null };
        }
      ).status;
    let status = await outputOf();
    while (status.state !== 'ready') status = await outputOf();
    const json = await download(rt, status.output?.sha256 ?? '');
    expect(json.contentType).toBe('application/json');
    expect(JSON.parse(await json.blob.text())).toMatchObject({ kind: 'report', id });
  });

  it('serves a sample archive once it is built', async () => {
    const rt = testRuntime({ roles: ['analyst'] });
    const call = callOf(rt);
    const list = (await call('listArtifacts', { query: { limit: 100 } })).body as {
      items: { sha256: string; sample_held?: boolean }[];
    };
    const held = list.items.find((a) => a.sample_held);
    const job = (await call('createArtifactArchive', {
      path: { sha256: held?.sha256 ?? '' },
      body: { reason: 'Detonation in the offline lab' },
    })) as { body: { archive_sha256?: string | null; href?: string } };
    const archive = job.body.archive_sha256 ?? '';
    expect(job.body.href).toBe(`/api/v1/objects/${archive}`);
    const file = await download(rt, archive);
    expect(file.contentType).toBe('application/zip');
    expect(JSON.parse(await file.blob.text())).toMatchObject({ kind: 'sample_archive' });
  });

  it('serves the members of a disclosure package', async () => {
    const rt = testRuntime({ roles: ['intel'] });
    const call = callOf(rt);
    const list = (await call('listDisclosures', { query: { limit: 10 } })).body as {
      items: { id: string }[];
    };
    const d = (await call('getDisclosure', { path: { id: list.items[0]?.id ?? '' } })).body as {
      package: { files: { sha256: string }[]; manifest_sha256: string };
    };
    for (const sha of [...d.package.files.map((f) => f.sha256), d.package.manifest_sha256])
      expect((await download(rt, sha)).blob.size).toBeGreaterThan(0);
  });

  it('keeps the rules: evidence.download, recordings served, captured content refused', async () => {
    const analyst = testRuntime({ roles: ['analyst'] });
    const reports = (await callOf(analyst)('listReports', { query: { limit: 100 } })).body as {
      items: { status: { output?: { sha256: string } | null } }[];
    };
    const output = reports.items.find((r) => r.status.output)?.status.output?.sha256 ?? '';
    const viewer = testRuntime({ roles: ['viewer'] });
    expect(await failure(download(viewer, output))).toMatchObject({
      status: 403,
      code: 'forbidden',
    });

    const w = testWorld();
    const s = w.sessions.find((x) =>
      w.material(x.summary.id)?.detail.links.some((l) => l.kind === 'request'),
    );
    const links = s ? (w.material(s.summary.id)?.detail.links ?? []) : [];
    const capture = links.find((l) => l.kind === 'capture')?.sha256 ?? '';
    const body = links.find((l) => l.kind === 'request')?.sha256 ?? '';
    expect((await download(analyst, capture)).blob.size).toBeGreaterThan(24);
    expect(await failure(download(analyst, body))).toMatchObject({
      status: 422,
      code: 'policy_violation',
    });
    expect(await failure(download(analyst, 'f'.repeat(64)))).toMatchObject({
      status: 404,
      code: 'not_found',
    });
  });
});
