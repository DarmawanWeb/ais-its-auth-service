import {
  ORG_ROLES,
  type OrgRole,
  type Role,
} from '@darmawanweb/ais-its-contracts/auth';

import {
  accessRoles,
  isRoleGrantable,
  type OrganizationKind,
} from './access-rules.js';

/**
 * View-as (`POST /auth/view-as`): a super admin previews the platform as an
 * `org_admin`, `fleet_manager`, `authority` or `viewer` of one organization.
 * The session becomes a view: every access token it issues — the one of the
 * start and every refresh until the exit — carries exactly the viewed role
 * in the viewed organization, so every service enforces that role's
 * permissions and tenancy (a true preview, not a UI switch); the subject
 * stays the super admin's own user id, so audit records name the real
 * person. Nothing here grants more than the super admin already holds:
 * `super_admin` holds every permission in every organization.
 *
 * @see docs/PLATFORM_SPEC.md §8.2 (claims), §8.4 (role matrix), §8.5 (tenancy)
 */

/** Roles a super admin may view as: every organization role, never `super_admin`. */
export const VIEW_AS_ROLES: readonly OrgRole[] = ORG_ROLES;

/** The facts of a session that decide the roles of its access tokens. */
export interface SessionAccessState {
  /** Active organization (the viewed one during a view). */
  readonly orgId: string | null;
  /** The viewed role while the session is a view, else `null`. */
  readonly viewAsRole: OrgRole | null;
}

/** Why a view cannot start, in the order the rules are checked. */
export type ViewAsRefusal =
  | 'account_inactive'
  | 'not_platform_admin'
  | 'already_viewing'
  | 'organization_not_found'
  | 'role_not_grantable';

/** What a start is checked against, read in its transaction. */
export interface ViewAsRequest {
  /** `users.is_platform_admin` now (the token may predate a change). */
  readonly isPlatformAdmin: boolean;
  readonly userStatus: 'active' | 'invited' | 'disabled';
  /** The session already is a view: views do not nest. */
  readonly viewing: boolean;
  /** Kind of the organization to view; `null` when there is no such organization. */
  readonly orgKind: OrganizationKind | null;
  readonly role: OrgRole;
}

/**
 * Decides whether a view may start: an active platform admin, a session
 * that is not a view already (exit first; a view cannot start another), an
 * existing organization (organizations have no suspended state: one that
 * exists is active), and a role the organization could grant a member
 * (`authority` only in organizations of kind `authority`, as for
 * memberships), so a view shows a combination a real user can have.
 *
 * @returns why it is refused, or `null` when it may start.
 */
export function viewAsRefusal(request: ViewAsRequest): ViewAsRefusal | null {
  if (request.userStatus !== 'active') return 'account_inactive';
  if (!request.isPlatformAdmin) return 'not_platform_admin';
  if (request.viewing) return 'already_viewing';
  if (request.orgKind === null) return 'organization_not_found';
  if (!isRoleGrantable(request.orgKind, request.role))
    return 'role_not_grantable';
  return null;
}

/**
 * The actor of the session's access tokens (RFC 8693 `act` claim): the
 * account itself while the session is a view, none otherwise.
 */
export function sessionActor(
  session: SessionAccessState,
  userId: string,
): { readonly userId: string } | undefined {
  return session.viewAsRole === null ? undefined : { userId };
}

/**
 * Roles of an access token of the session (spec §8.2): during a view exactly
 * the viewed role — and none once the account is no longer a platform admin
 * (the refresh refuses such a view before, see {@link sessionOrgAccess}) —,
 * otherwise the membership role in the active organization plus
 * `super_admin` for platform admins.
 */
export function sessionRoles(
  session: SessionAccessState,
  isPlatformAdmin: boolean,
  membershipRole: OrgRole | null,
): Role[] {
  if (session.viewAsRole !== null)
    return isPlatformAdmin ? [session.viewAsRole] : [];
  return accessRoles(membershipRole, isPlatformAdmin);
}

/**
 * Whether the session's active organization still grants the account
 * access (the `orgAccess` of a refresh, spec §8.3). A view is backed by the
 * platform role alone, never by a membership: it holds only while the
 * account is a platform admin and the viewed organization exists. Other
 * sessions: no organization, a platform admin, or a member.
 */
export function sessionOrgAccess(
  session: SessionAccessState,
  isPlatformAdmin: boolean,
  isMember: boolean,
): boolean {
  if (session.viewAsRole !== null)
    return isPlatformAdmin && session.orgId !== null;
  return session.orgId === null || isPlatformAdmin || isMember;
}

/** The session's access after a view ends. */
export interface ViewExit {
  /** The organization active again. */
  readonly orgId: string | null;
  /** Roles of its tokens. */
  readonly roles: Role[];
}

/**
 * Where a view returns to (`POST /auth/view-as/exit`): the organization that
 * was active before it, with the roles the account holds there now (spec
 * §8.2, recomputed — never more than the account has). An account that may
 * no longer enter that organization (neither a platform admin nor a member
 * any more) returns to no organization.
 *
 * @param membershipRole the account's role in `returnOrgId` (`null`: none, or no organization).
 */
export function viewExit(
  returnOrgId: string | null,
  isPlatformAdmin: boolean,
  membershipRole: OrgRole | null,
): ViewExit {
  if (returnOrgId !== null && !isPlatformAdmin && membershipRole === null)
    return { orgId: null, roles: accessRoles(null, false) };
  return {
    orgId: returnOrgId,
    roles: accessRoles(membershipRole, isPlatformAdmin),
  };
}
