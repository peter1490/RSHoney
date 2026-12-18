/**
 * The generated contract must match `schemas/openapi.json`: when the schema changes and
 * `npm run gen:api` was not run (or a generated file was edited by hand), this test fails.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generate, OUT_DIR, SCHEMA_PATH } from '../../../scripts/gen-api.mjs';
import { CONTRACT_SHA256 } from './meta';
import { OPERATIONS } from './operations';

describe('generated contract', () => {
  const text = readFileSync(SCHEMA_PATH, 'utf8');
  const fresh = generate(text);

  it('was generated from the current schemas/openapi.json', () => {
    expect(CONTRACT_SHA256, 'run `npm run gen:api`').toBe(fresh.digest);
  });

  it.each(['schemas.ts', 'operations.ts', 'meta.ts', 'contract.json'])(
    '%s is exactly what the generator writes',
    (name) => {
      const committed = readFileSync(join(OUT_DIR, name), 'utf8');
      expect(
        committed === fresh.files[name],
        `${name} is stale or edited: run \`npm run gen:api\``,
      ).toBe(true);
    },
  );

  it('lists every operation of the schema', () => {
    expect(Object.keys(OPERATIONS)).toHaveLength(fresh.operationCount);
  });
});
