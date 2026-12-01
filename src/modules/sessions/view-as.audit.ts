import type { AuditEntry } from '@darmawanweb/ais-its-nest/audit';

import type { SessionRow } from '../../db/database.js';

/** Audited actions of views (README, _Events_). */
export const VIEW_AS_ACTIONS = {
  start: 'auth.view_as.start',
  end: 'auth.view_as.end',
} as const;

/** How a view ended: the super admin left it, or signed out while viewing. */
export type ViewEndReason = 'exit' | 'logout';

/**
 * `auth.view_as.start`: the actor is the super admin (their own user id),
 * `orgId` the viewed organization (so its `audit:read` holders see who
 * viewed it, as they see that person's actions during the view), the role in
 * `meta.role`. The records of a view name no other organization — not the
 * one active before it, nor the one the exit returns to: the viewed
 * organization's admins read them, and another tenant's id is none of their
 * business.
 *
 * @param view the session row after the start.
 */
export function viewStartedEntry(view: SessionRow): AuditEntry {
  return {
    action: VIEW_AS_ACTIONS.start,
    targetType: 'session',
    targetId: view.id,
    orgId: view.orgId,
    meta: { role: view.viewAsRole },
  };
}

/**
 * `auth.view_as.end`, in the viewed organization like the start: the role,
 * the start time and why it ended (`meta.reason`). A view that ends with
 * its session otherwise (revocation, password reset, disabled account,
 * deleted organization, expiry) gets no end record of its own: the
 * session's end (where it is audited) closes it.
 *
 * @param view the session row before the end.
 */
export function viewEndedEntry(
  view: SessionRow,
  reason: ViewEndReason,
): AuditEntry {
  return {
    action: VIEW_AS_ACTIONS.end,
    targetType: 'session',
    targetId: view.id,
    orgId: view.orgId,
    meta: {
      role: view.viewAsRole,
      startedAt: view.viewAsStartedAt?.toISOString() ?? null,
      reason,
    },
  };
}
