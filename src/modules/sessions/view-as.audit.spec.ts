import { AuditRecordedV1Schema } from '@darmawanweb/ais-its-contracts/events';
import { describe, expect, it } from 'vitest';

import type { SessionRow } from '../../db/database.js';
import {
  VIEW_AS_ACTIONS,
  viewEndedEntry,
  viewStartedEntry,
} from './view-as.audit.js';

const VIEWED = '01a1f000-0000-7000-8000-000000000001';
const HOME = '01a1f000-0000-7000-8000-000000000002';

const VIEW: SessionRow = {
  id: '01a1f000-0000-7000-8000-00000000000a',
  userId: '01a1f000-0000-7000-8000-00000000000b',
  orgId: VIEWED,
  createdAt: new Date('2026-12-01T08:00:00Z'),
  lastUsedAt: new Date('2026-12-01T09:00:00Z'),
  revokedAt: null,
  ip: null,
  userAgent: null,
  viewAsRole: 'fleet_manager',
  viewAsStartedAt: new Date('2026-12-01T09:00:00Z'),
  viewAsReturnOrgId: HOME,
};

describe('audit records of views', () => {
  it('records the start in the viewed organization with the role', () => {
    expect(viewStartedEntry(VIEW)).toEqual({
      action: 'auth.view_as.start',
      targetType: 'session',
      targetId: VIEW.id,
      orgId: VIEWED,
      meta: { role: 'fleet_manager' },
    });
  });

  it('records the end with the role, the start time and why it ended', () => {
    expect(viewEndedEntry(VIEW, 'exit')).toEqual({
      action: 'auth.view_as.end',
      targetType: 'session',
      targetId: VIEW.id,
      orgId: VIEWED,
      meta: {
        role: 'fleet_manager',
        startedAt: '2026-12-01T09:00:00.000Z',
        reason: 'exit',
      },
    });
    expect(viewEndedEntry(VIEW, 'logout').meta).toEqual({
      role: 'fleet_manager',
      startedAt: '2026-12-01T09:00:00.000Z',
      reason: 'logout',
    });
  });

  it("never names another organization in the viewed organization's records", () => {
    // The viewed organization's admins read them: the organization the
    // session left for the view (and returns to) is another tenant's.
    for (const entry of [
      viewStartedEntry(VIEW),
      viewEndedEntry(VIEW, 'exit'),
      viewEndedEntry(VIEW, 'logout'),
    ]) {
      expect(JSON.stringify(entry), entry.action).not.toContain(HOME);
    }
  });

  it('uses action names the audit.recorded.v1 contract accepts', () => {
    for (const action of Object.values(VIEW_AS_ACTIONS)) {
      const parsed = AuditRecordedV1Schema.safeParse({
        actorType: 'user',
        actorId: VIEW.userId,
        orgId: VIEWED,
        action,
        targetType: 'session',
        targetId: VIEW.id,
        ip: null,
        userAgent: null,
        meta: {},
        at: '2026-12-01T09:00:00.000Z',
      });
      expect(parsed.success, action).toBe(true);
    }
  });
});
