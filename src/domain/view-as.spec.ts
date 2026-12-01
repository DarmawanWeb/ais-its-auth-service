import {
  ORG_ROLES,
  type OrgRole,
  ROLES,
} from '@darmawanweb/ais-its-contracts/auth';
import { describe, expect, it } from 'vitest';

import { ORGANIZATION_KINDS, type OrganizationKind } from './access-rules.js';
import {
  sessionActor,
  sessionOrgAccess,
  sessionRoles,
  VIEW_AS_ROLES,
  type ViewAsRequest,
  viewAsRefusal,
  viewExit,
} from './view-as.js';

const ORG = '01a1f000-0000-7000-8000-000000000001';
const HOME = '01a1f000-0000-7000-8000-000000000002';
const USER = '01a1f000-0000-7000-8000-000000000003';

/** A start a super admin may make (each test changes one fact). */
const ALLOWED: ViewAsRequest = {
  isPlatformAdmin: true,
  userStatus: 'active',
  viewing: false,
  orgKind: 'shipping_company',
  role: 'viewer',
};

describe('view-as rules', () => {
  it('views every organization role and never super_admin', () => {
    expect(VIEW_AS_ROLES).toEqual(ORG_ROLES);
    expect(VIEW_AS_ROLES).not.toContain('super_admin');
    expect(
      ROLES.filter((role) => !VIEW_AS_ROLES.includes(role as OrgRole)),
    ).toEqual(['super_admin']);
  });

  it('lets an active platform admin start a view of an existing organization', () => {
    for (const role of ['org_admin', 'fleet_manager', 'viewer'] as const) {
      for (const orgKind of ORGANIZATION_KINDS) {
        expect(viewAsRefusal({ ...ALLOWED, role, orgKind })).toBeNull();
      }
    }
    expect(
      viewAsRefusal({ ...ALLOWED, role: 'authority', orgKind: 'authority' }),
    ).toBeNull();
  });

  it.each<[string, Partial<ViewAsRequest>, string]>([
    ['a disabled account', { userStatus: 'disabled' }, 'account_inactive'],
    ['an invited account', { userStatus: 'invited' }, 'account_inactive'],
    [
      'an account that is no platform admin',
      { isPlatformAdmin: false },
      'not_platform_admin',
    ],
    [
      'a session that already is a view (no nesting)',
      { viewing: true },
      'already_viewing',
    ],
    ['an unknown organization', { orgKind: null }, 'organization_not_found'],
  ])('refuses %s', (_, change, refusal) => {
    expect(viewAsRefusal({ ...ALLOWED, ...change })).toBe(refusal);
  });

  it('views authority only in organizations of kind authority, like memberships', () => {
    const others: OrganizationKind[] = [
      'shipping_company',
      'platform',
      'research',
    ];
    for (const orgKind of others) {
      expect(viewAsRefusal({ ...ALLOWED, role: 'authority', orgKind })).toBe(
        'role_not_grantable',
      );
    }
  });

  it('checks identity before the session, the organization and the role', () => {
    expect(
      viewAsRefusal({
        isPlatformAdmin: false,
        userStatus: 'active',
        viewing: true,
        orgKind: null,
        role: 'authority',
      }),
    ).toBe('not_platform_admin');
    expect(viewAsRefusal({ ...ALLOWED, viewing: true, orgKind: null })).toBe(
      'already_viewing',
    );
    expect(
      viewAsRefusal({ ...ALLOWED, orgKind: null, role: 'authority' }),
    ).toBe('organization_not_found');
  });

  it('gives the tokens of a view exactly the viewed role, never super_admin', () => {
    for (const role of VIEW_AS_ROLES) {
      expect(
        sessionRoles({ orgId: ORG, viewAsRole: role }, true, null),
      ).toEqual([role]);
      // A membership in the viewed organization does not leak into the view.
      expect(
        sessionRoles({ orgId: ORG, viewAsRole: role }, true, 'org_admin'),
      ).toEqual([role]);
    }
    // Once the account is no platform admin, a view grants nothing.
    expect(
      sessionRoles({ orgId: ORG, viewAsRole: 'org_admin' }, false, 'viewer'),
    ).toEqual([]);
  });

  it('keeps the roles of other sessions (membership role plus super_admin)', () => {
    expect(
      sessionRoles({ orgId: ORG, viewAsRole: null }, false, 'viewer'),
    ).toEqual(['viewer']);
    expect(
      sessionRoles({ orgId: ORG, viewAsRole: null }, true, 'org_admin'),
    ).toEqual(['org_admin', 'super_admin']);
    expect(sessionRoles({ orgId: null, viewAsRole: null }, true, null)).toEqual(
      ['super_admin'],
    );
  });

  it('backs a view by the platform role alone when refreshing', () => {
    expect(
      sessionOrgAccess({ orgId: ORG, viewAsRole: 'viewer' }, true, false),
    ).toBe(true);
    // A membership does not keep a view alive once the platform role is gone.
    expect(
      sessionOrgAccess({ orgId: ORG, viewAsRole: 'viewer' }, false, true),
    ).toBe(false);
    // The viewed organization was deleted under the session.
    expect(
      sessionOrgAccess({ orgId: null, viewAsRole: 'viewer' }, true, false),
    ).toBe(false);
  });

  it('keeps the organization access rule of other sessions', () => {
    expect(
      sessionOrgAccess({ orgId: null, viewAsRole: null }, false, false),
    ).toBe(true);
    expect(
      sessionOrgAccess({ orgId: ORG, viewAsRole: null }, false, true),
    ).toBe(true);
    expect(
      sessionOrgAccess({ orgId: ORG, viewAsRole: null }, true, false),
    ).toBe(true);
    expect(
      sessionOrgAccess({ orgId: ORG, viewAsRole: null }, false, false),
    ).toBe(false);
  });

  it('names the account as the actor of a view’s tokens only', () => {
    expect(
      sessionActor({ orgId: ORG, viewAsRole: 'fleet_manager' }, USER),
    ).toEqual({
      userId: USER,
    });
    expect(
      sessionActor({ orgId: ORG, viewAsRole: null }, USER),
    ).toBeUndefined();
  });

  it('returns to the organization active before the view with the roles held there now', () => {
    expect(viewExit(HOME, true, 'org_admin')).toEqual({
      orgId: HOME,
      roles: ['org_admin', 'super_admin'],
    });
    expect(viewExit(HOME, true, null)).toEqual({
      orgId: HOME,
      roles: ['super_admin'],
    });
    expect(viewExit(null, true, null)).toEqual({
      orgId: null,
      roles: ['super_admin'],
    });
  });

  it('never returns more than the account holds once it is no platform admin', () => {
    expect(viewExit(HOME, false, 'viewer')).toEqual({
      orgId: HOME,
      roles: ['viewer'],
    });
    // Not a member of the former organization any more: back to none.
    expect(viewExit(HOME, false, null)).toEqual({ orgId: null, roles: [] });
    expect(viewExit(null, false, null)).toEqual({ orgId: null, roles: [] });
  });
});
