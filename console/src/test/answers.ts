/**
 * Puts another answer in place of the mock's, checked against the contract first: a test can only
 * put on screen what the API could have sent.
 */

import { vi } from 'vitest';
import type { OperationId, SuccessBody } from '@/api/contract';
import { createContractValidator } from '@/api/mock/validator';
import { reportViolation, type TestRuntime } from './utils';

type Untyped = (op: string, req?: unknown) => Promise<{ status: number; body: unknown }>;

const validator = createContractValidator();

/**
 * From now on, `op` answers `change(body)`. A body the contract does not allow fails the test.
 * The mock still handles the request (and validates it), so access and errors are its own.
 */
export function answerWith<I extends OperationId>(
  runtime: TestRuntime,
  op: I,
  change: (body: SuccessBody<I>, req: unknown) => SuccessBody<I>,
) {
  const transport = runtime.transport as unknown as { call: Untyped };
  // A second change of the same runtime stacks on the first: spying again replaces the one spy,
  // so the answer before it is taken from what that spy did until now.
  const before = vi.isMockFunction(transport.call) ? transport.call.getMockImplementation() : null;
  const real = before ?? transport.call.bind(runtime.transport);
  return vi.spyOn(transport, 'call').mockImplementation(async (id, req) => {
    const r = await real(id, req);
    if (id !== op) return r;
    const body = change(structuredClone(r.body) as SuccessBody<I>, req);
    const problems = validator.response(op, r.status, body);
    if (problems.length)
      reportViolation(`test answer of ${op} does not match the contract: ${problems.join('; ')}`);
    return { ...r, body };
  });
}
