import { sanitizeError } from '@darmawanweb/ais-its-nest/db';
import { DrizzleQueryError } from 'drizzle-orm/errors';
import { describe, expect, it } from 'vitest';

import {
  isMissingSessionOrganization,
  SESSION_ORG_CONSTRAINT,
} from './sessions.repository.js';

/** A driver error as `pg` raises it: SQLSTATE, severity and constraint. */
function driverError(code: string, constraint?: string): Error {
  return Object.assign(new Error('the statement failed'), {
    severity: 'ERROR',
    code,
    constraint,
    table: 'sessions',
  });
}

/** `cause` the way drizzle reports a failed statement. */
function failedQuery(cause: Error): DrizzleQueryError {
  return new DrizzleQueryError(
    'update "auth"."sessions" set "org_id" = $1, "last_used_at" = now() where …',
    ['01a1f000-0000-7000-8000-000000000001'],
    cause,
  );
}

/**
 * The organization a session write makes active was deleted meanwhile: its
 * foreign key violation is told apart from every other failure, also once
 * the kit sanitized the error.
 */
describe('isMissingSessionOrganization', () => {
  it('recognizes the violation of the foreign key of sessions.org_id', () => {
    const violation = failedQuery(driverError('23503', SESSION_ORG_CONSTRAINT));
    expect(isMissingSessionOrganization(violation)).toBe(true);
    expect(isMissingSessionOrganization(violation.cause)).toBe(true);
    expect(isMissingSessionOrganization(sanitizeError(violation))).toBe(true);
  });

  it('ignores other constraints and other failures', () => {
    for (const error of [
      failedQuery(driverError('23503', 'sessions_user_id_fkey')),
      failedQuery(driverError('23505', SESSION_ORG_CONSTRAINT)),
      failedQuery(driverError('40P01')),
      new Error('Connection terminated unexpectedly'),
      undefined,
    ]) {
      expect(isMissingSessionOrganization(error)).toBe(false);
    }
  });
});
