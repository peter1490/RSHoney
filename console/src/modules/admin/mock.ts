/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Mock of the `admin` and `approvals` API modules: the approvals flow is in `approvalsMock.ts`,
 * the administration operations in `adminMock.ts`. Both write to one hash-chained audit trail.
 */

import { defineMock } from '@/api/mock/kit';
import { adminMock, auditTrail } from './adminMock';
import { approvalsMock } from './approvalsMock';

export default defineMock((ctx) => {
  const audit = auditTrail(ctx);
  const approvals = approvalsMock(ctx, audit);
  const admin = adminMock(ctx, audit);
  return {
    handlers: { ...approvals.handlers, ...admin.handlers },
    catalogs: { ...approvals.catalogs, ...admin.catalogs },
  };
});
