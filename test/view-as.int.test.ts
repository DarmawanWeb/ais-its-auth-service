import { ROLE_PERMISSIONS } from '@darmawanweb/ais-its-contracts/auth';
import { newId } from '@darmawanweb/ais-its-contracts/domain';
import { verifyAccessToken } from '@darmawanweb/ais-its-nest/auth';
import { PG_POOL, type Pool } from '@darmawanweb/ais-its-nest/db';
import { waitFor } from '@darmawanweb/ais-its-nest/testing';
import { createLocalJWKSet, decodeJwt, type JSONWebKeySet } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  raceOrganizationDeletion,
  type Session,
  startTestService,
  TEST_ADMIN,
  TEST_PASSWORD,
  type TestService,
  WEB_ORIGIN,
} from './support/test-service.js';

interface ViewAsBody {
  readonly role: string;
  readonly orgId: string;
  readonly orgName: string;
  readonly orgSlug: string;
  readonly orgKind: string;
  readonly realRoles: string[];
  readonly returnOrgId: string | null;
  readonly startedAt: string;
}

interface ViewAsResponse {
  readonly accessToken: string;
  readonly expiresIn: number;
  readonly activeOrgId: string | null;
  readonly viewAs: ViewAsBody | null;
}

interface AuditRecord {
  readonly id: string;
  readonly action: string;
  readonly source: string;
  readonly actorId: string | null;
  readonly actorEmail: string | null;
  readonly orgId: string | null;
  readonly orgName: string | null;
  readonly targetType: string | null;
  readonly targetId: string | null;
  readonly meta: Record<string, unknown>;
}

interface SessionState {
  readonly org_id: string | null;
  readonly view_as_role: string | null;
  readonly view_as_started_at: Date | null;
  readonly view_as_return_org_id: string | null;
  readonly revoked_at: Date | null;
}

/**
 * View-as (`POST /auth/view-as`, `/auth/view-as/exit`): a super admin
 * previews the platform as an organization role. The view is state of the
 * session: its tokens carry exactly the viewed role in the viewed
 * organization (so every route enforces that role), refreshes keep it, the
 * exit restores the super admin in the same session, `GET /me` reports it,
 * and start and end are audited in the viewed organization.
 */
describe('view-as: super admins view the platform as an organization role', () => {
  let service: TestService;
  let pool: Pool;

  beforeAll(async () => {
    service = await startTestService();
    pool = service.app.get<Pool>(PG_POOL);
  });

  afterAll(async () => {
    await service.close();
  });

  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

  const request = (
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    headers: Record<string, string>,
    payload?: unknown,
  ) =>
    service.app.inject({
      method,
      url,
      headers,
      ...(payload === undefined ? {} : { payload: payload as object }),
    });

  const startView = (headers: Record<string, string>, payload: unknown) =>
    request('POST', '/api/v2/auth/view-as', headers, payload);

  const exitView = (headers: Record<string, string>) =>
    request('POST', '/api/v2/auth/view-as/exit', headers);

  /** Starts a view and fails the test unless it answers 200. */
  const startOk = async (
    headers: Record<string, string>,
    payload: { readonly orgId: string; readonly role: string },
  ): Promise<ViewAsResponse & { readonly viewAs: ViewAsBody }> => {
    const response = await startView(headers, payload);
    expect(response.statusCode, response.body).toBe(200);
    const body = response.json<ViewAsResponse>();
    if (body.viewAs === null) throw new Error('The start returned no view');
    return { ...body, viewAs: body.viewAs };
  };

  /** Leaves a view and fails the test unless it answers 200. */
  const exitOk = async (
    headers: Record<string, string>,
  ): Promise<ViewAsResponse> => {
    const response = await exitView(headers);
    expect(response.statusCode, response.body).toBe(200);
    return response.json<ViewAsResponse>();
  };

  const refresh = (cookie: string) =>
    service.app.inject({
      method: 'POST',
      url: '/api/v2/auth/refresh',
      headers: { cookie, origin: WEB_ORIGIN },
    });

  const nextCookie = (response: { headers: Record<string, unknown> }) =>
    String(response.headers['set-cookie']).split(';')[0] ?? '';

  const idOf = (session: Session) => (session.body.user as { id: string }).id;

  const sidOf = (token: string) => String(decodeJwt(token).sid);

  const sessionState = async (id: string): Promise<SessionState> => {
    const { rows } = await pool.query<SessionState>(
      'SELECT org_id, view_as_role, view_as_started_at, view_as_return_org_id, revoked_at FROM sessions WHERE id = $1',
      [id],
    );
    const [row] = rows;
    if (row === undefined) throw new Error(`No session ${id}`);
    return row;
  };

  const auditLogs = async (
    headers: Record<string, string>,
    query: string,
  ): Promise<AuditRecord[]> => {
    const response = await request(
      'GET',
      `/api/v2/audit-logs${query}`,
      headers,
    );
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{ data: AuditRecord[] }>().data;
  };

  it('starts a view: exactly the viewed role in the viewed organization, the super admin as subject and actor', async () => {
    const org = await service.createOrganization(
      'shipping_company',
      'PT Pratinjau Bahari',
    );
    const admin = await service.loginAdmin();
    const adminId = idOf(admin);
    const platformOrgId = String(admin.body.activeOrgId);
    const sid = sidOf(admin.accessToken);

    const response = await startView(admin.headers, {
      orgId: org.id,
      role: 'viewer',
    });
    expect(response.statusCode, response.body).toBe(200);
    // The view is state of the session: the refresh cookie stays as it is.
    expect(response.headers['set-cookie']).toBeUndefined();
    const view = response.json<ViewAsResponse>();
    expect(view).toMatchObject({
      expiresIn: 900,
      activeOrgId: org.id,
      viewAs: {
        role: 'viewer',
        orgId: org.id,
        orgName: 'PT Pratinjau Bahari',
        orgSlug: org.slug,
        orgKind: 'shipping_company',
        realRoles: ['org_admin', 'super_admin'],
        returnOrgId: platformOrgId,
      },
    });
    expect(Number.isNaN(Date.parse(String(view.viewAs?.startedAt)))).toBe(
      false,
    );

    const claims = decodeJwt(view.accessToken);
    expect(claims).toMatchObject({
      sub: adminId,
      sid,
      org: org.id,
      roles: ['viewer'],
      email: TEST_ADMIN.email,
      typ: 'access',
      act: { sub: adminId },
    });
    expect(Number(claims.exp) - Number(claims.iat)).toBe(900);

    // Every other service verifies it with the published keys (the kit's
    // verifier) and gets exactly the viewed role: the act claim is dropped.
    const jwks = await request('GET', '/.well-known/jwks.json', {});
    const principal = await verifyAccessToken(view.accessToken, {
      issuer: service.config.AUTH_ISSUER,
      audience: service.config.AUTH_AUDIENCE,
      keyResolver: createLocalJWKSet(jwks.json<JSONWebKeySet>()),
    });
    expect(principal.toJSON()).toEqual({
      kind: 'user',
      id: adminId,
      sessionId: sid,
      orgId: org.id,
      roles: ['viewer'],
      email: TEST_ADMIN.email,
      name: expect.any(String) as unknown,
    });
    expect(principal.isPlatformAdmin).toBe(false);
    expect(principal.canAccessOrg(platformOrgId)).toBe(false);

    // The gateway's forwardAuth passes the viewed role on.
    const verify = await request(
      'GET',
      '/api/v2/auth/verify',
      bearer(view.accessToken),
    );
    expect(verify.statusCode).toBe(200);
    expect(verify.headers['x-user-id']).toBe(adminId);
    expect(verify.headers['x-org-id']).toBe(org.id);
    expect(verify.headers['x-roles']).toBe('viewer');

    // GET /me: the token's access, the account, and the session's view.
    const me = await request('GET', '/api/v2/me', bearer(view.accessToken));
    expect(me.statusCode).toBe(200);
    expect(me.json()).toMatchObject({
      id: adminId,
      email: TEST_ADMIN.email,
      isPlatformAdmin: true,
      activeOrgId: org.id,
      roles: ['viewer'],
      permissions: [...ROLE_PERMISSIONS.viewer].sort(),
      viewAs: view.viewAs,
    });
    // The view describes the session: a token of it from before the start
    // sees it too (its own roles stay those it was signed with).
    const before = await request('GET', '/api/v2/me', admin.headers);
    expect(before.json()).toMatchObject({
      activeOrgId: platformOrgId,
      roles: ['org_admin', 'super_admin'],
      viewAs: { role: 'viewer', orgId: org.id },
    });

    const state = await sessionState(sid);
    expect(state).toMatchObject({
      org_id: org.id,
      view_as_role: 'viewer',
      view_as_return_org_id: platformOrgId,
      revoked_at: null,
    });
    expect(state.view_as_started_at).toBeInstanceOf(Date);

    await exitOk(bearer(view.accessToken));
  });

  it('enforces the viewed role on this service: a viewer is refused on org_admin-only routes', async () => {
    const org = await service.createOrganization();
    const admin = await service.loginAdmin();
    const view = await startOk(admin.headers, {
      orgId: org.id,
      role: 'viewer',
    });
    const viewer = bearer(view.accessToken);

    for (const url of [
      `/api/v2/organizations/${org.id}/members`,
      `/api/v2/organizations/${org.id}/invitations`,
      '/api/v2/api-keys',
      '/api/v2/audit-logs',
      '/api/v2/organizations',
      '/api/v2/users',
    ]) {
      const response = await request('GET', url, viewer);
      expect(response.statusCode, url).toBe(403);
      expect(response.json(), url).toMatchObject({ code: 'FORBIDDEN' });
    }
    const invite = await request(
      'POST',
      `/api/v2/organizations/${org.id}/members`,
      viewer,
      { email: service.email('invitee'), name: 'Invitee', role: 'viewer' },
    );
    expect(invite.statusCode).toBe(403);
    // Platform administration and a view of a view are refused too.
    for (const url of ['/api/v2/auth/keys/rotate', '/api/v2/auth/view-as']) {
      const response = await request('POST', url, viewer, {
        orgId: org.id,
        role: 'viewer',
      });
      expect(response.statusCode, url).toBe(403);
      expect(response.json(), url).toMatchObject({
        code: 'PLATFORM_ADMIN_REQUIRED',
      });
    }
    // Self-service of the signed-in account still works.
    expect(
      (await request('GET', '/api/v2/auth/sessions', viewer)).statusCode,
    ).toBe(200);

    await exitOk(viewer);
  });

  it('confines an org_admin view to its organization, without platform powers', async () => {
    const org = await service.createOrganization(
      'shipping_company',
      'PT Admin Pratinjau',
    );
    const other = await service.createOrganization();
    const admin = await service.loginAdmin();
    const view = await startOk(admin.headers, {
      orgId: org.id,
      role: 'org_admin',
    });
    const orgAdmin = bearer(view.accessToken);
    expect(decodeJwt(view.accessToken).roles).toEqual(['org_admin']);

    const members = await request(
      'GET',
      `/api/v2/organizations/${org.id}/members`,
      orgAdmin,
    );
    expect(members.statusCode).toBe(200);
    const foreign = await request(
      'GET',
      `/api/v2/organizations/${other.id}/members`,
      orgAdmin,
    );
    expect(foreign.statusCode).toBe(403);
    expect(
      (await request('GET', '/api/v2/organizations', orgAdmin)).statusCode,
    ).toBe(403);
    // ais:ingest is granted by super admins only: not in the preview.
    const key = await request('POST', '/api/v2/api-keys', orgAdmin, {
      name: 'Pratinjau',
      scopes: ['ais:ingest'],
    });
    expect(key.statusCode).toBe(403);
    expect(key.json()).toMatchObject({ code: 'SCOPE_NOT_GRANTABLE' });

    await exitOk(orgAdmin);
  });

  it('lets only super admins start a view, of an existing organization, as an organization role', async () => {
    const org = await service.createOrganization();
    const authorityOrg = await service.createOrganization(
      'authority',
      'Otoritas Pratinjau',
    );
    const member = await service.createUser({
      email: service.email('member'),
      memberships: [{ orgId: org.id, role: 'org_admin' }],
    });
    const memberSession = await service.login(member.email, TEST_PASSWORD);
    const notAdmin = await startView(memberSession.headers, {
      orgId: org.id,
      role: 'viewer',
    });
    expect(notAdmin.statusCode).toBe(403);
    expect(notAdmin.json()).toMatchObject({ code: 'PLATFORM_ADMIN_REQUIRED' });

    const admin = await service.loginAdmin();
    for (const payload of [
      { orgId: org.id, role: 'super_admin' },
      { orgId: org.id, role: 'root' },
      { orgId: org.id },
      { orgId: 'not-a-uuid', role: 'viewer' },
      { role: 'viewer' },
    ]) {
      const response = await startView(admin.headers, payload);
      expect(response.statusCode, JSON.stringify(payload)).toBe(400);
      expect(response.json()).toMatchObject({ code: 'VALIDATION_FAILED' });
    }
    const unknown = await startView(admin.headers, {
      orgId: newId(),
      role: 'viewer',
    });
    expect(unknown.statusCode).toBe(404);
    expect(unknown.json()).toMatchObject({ code: 'ORGANIZATION_NOT_FOUND' });
    const notGrantable = await startView(admin.headers, {
      orgId: org.id,
      role: 'authority',
    });
    expect(notGrantable.statusCode).toBe(422);
    expect(notGrantable.json()).toMatchObject({ code: 'ROLE_NOT_GRANTABLE' });
    // None of the refusals touched the session.
    expect(await sessionState(sidOf(admin.accessToken))).toMatchObject({
      view_as_role: null,
      view_as_return_org_id: null,
    });

    const authority = await startOk(admin.headers, {
      orgId: authorityOrg.id,
      role: 'authority',
    });
    expect(decodeJwt(authority.accessToken).roles).toEqual(['authority']);
    const view = bearer(authority.accessToken);

    // Views do not nest: the view's token is no platform admin, and the
    // super admin's token of the same session finds the view active.
    const nested = await startView(view, { orgId: org.id, role: 'viewer' });
    expect(nested.statusCode).toBe(403);
    expect(nested.json()).toMatchObject({ code: 'PLATFORM_ADMIN_REQUIRED' });
    const again = await startView(admin.headers, {
      orgId: org.id,
      role: 'viewer',
    });
    expect(again.statusCode).toBe(409);
    expect(again.json()).toMatchObject({ code: 'VIEW_AS_ACTIVE' });
    // A view keeps its organization: no switch with either token.
    for (const headers of [view, admin.headers]) {
      const switched = await request(
        'POST',
        '/api/v2/auth/switch-org',
        headers,
        {
          orgId: org.id,
        },
      );
      expect(switched.statusCode).toBe(409);
      expect(switched.json()).toMatchObject({ code: 'VIEW_AS_ACTIVE' });
    }
    const me = await request('GET', '/api/v2/me', view);
    expect(me.json()).toMatchObject({
      activeOrgId: authorityOrg.id,
      viewAs: {
        role: 'authority',
        orgId: authorityOrg.id,
        orgKind: 'authority',
      },
    });
    await exitOk(view);

    // A token that predates the withdrawal of the platform role.
    const former = await service.createUser({
      email: service.email('former-admin'),
      platformAdmin: true,
    });
    const formerSession = await service.login(former.email, TEST_PASSWORD);
    await pool.query(
      'UPDATE users SET is_platform_admin = false WHERE id = $1',
      [former.id],
    );
    const stale = await startView(formerSession.headers, {
      orgId: org.id,
      role: 'viewer',
    });
    expect(stale.statusCode).toBe(403);
    expect(stale.json()).toMatchObject({ code: 'PLATFORM_ADMIN_REQUIRED' });
    expect(
      (await sessionState(sidOf(formerSession.accessToken))).view_as_role,
    ).toBeNull();
  });

  it('serializes concurrent starts of one session: one view wins, the other finds it active', async () => {
    const first = await service.createOrganization();
    const second = await service.createOrganization();
    const admin = await service.loginAdmin();
    const responses = await Promise.all([
      startView(admin.headers, { orgId: first.id, role: 'viewer' }),
      startView(admin.headers, { orgId: second.id, role: 'org_admin' }),
    ]);
    expect(responses.map((response) => response.statusCode).sort()).toEqual([
      200, 409,
    ]);
    const winner = responses.find((response) => response.statusCode === 200);
    const view = winner?.json<ViewAsResponse>().viewAs;
    const state = await sessionState(sidOf(admin.accessToken));
    expect(state).toMatchObject({
      org_id: view?.orgId,
      view_as_role: view?.role,
    });
    await exitOk(admin.headers);
  });

  it('keeps the view across refreshes until the exit restores the super admin in the same session', async () => {
    const org = await service.createOrganization();
    const admin = await service.loginAdmin();
    const adminId = idOf(admin);
    const platformOrgId = String(admin.body.activeOrgId);
    const sid = sidOf(admin.accessToken);
    await startOk(admin.headers, { orgId: org.id, role: 'fleet_manager' });

    let cookie = admin.cookie;
    let viewToken = '';
    for (let round = 0; round < 2; round += 1) {
      const refreshed = await refresh(cookie);
      expect(refreshed.statusCode, refreshed.body).toBe(200);
      cookie = nextCookie(refreshed);
      viewToken = refreshed.json<{ accessToken: string }>().accessToken;
      expect(decodeJwt(viewToken)).toMatchObject({
        sub: adminId,
        sid,
        org: org.id,
        roles: ['fleet_manager'],
        act: { sub: adminId },
      });
    }
    const me = await request('GET', '/api/v2/me', bearer(viewToken));
    expect(me.json()).toMatchObject({
      roles: ['fleet_manager'],
      permissions: [...ROLE_PERMISSIONS.fleet_manager].sort(),
      viewAs: { role: 'fleet_manager', orgId: org.id },
    });

    const exit = await exitView(bearer(viewToken));
    expect(exit.statusCode, exit.body).toBe(200);
    expect(exit.headers['set-cookie']).toBeUndefined();
    expect(exit.json()).toMatchObject({
      expiresIn: 900,
      activeOrgId: platformOrgId,
      viewAs: null,
    });
    const restored = exit.json<ViewAsResponse>().accessToken;
    const restoredClaims = decodeJwt(restored);
    expect(restoredClaims).toMatchObject({
      sub: adminId,
      sid,
      org: platformOrgId,
      roles: ['org_admin', 'super_admin'],
    });
    expect(restoredClaims).not.toHaveProperty('act');
    expect(
      (await request('GET', '/api/v2/organizations', bearer(restored)))
        .statusCode,
    ).toBe(200);
    expect(await sessionState(sid)).toMatchObject({
      org_id: platformOrgId,
      view_as_role: null,
      view_as_started_at: null,
      view_as_return_org_id: null,
      revoked_at: null,
    });

    // Refreshes follow the session again.
    const after = await refresh(cookie);
    expect(after.statusCode).toBe(200);
    const afterClaims = decodeJwt(
      after.json<{ accessToken: string }>().accessToken,
    );
    expect(afterClaims).toMatchObject({
      org: platformOrgId,
      roles: ['org_admin', 'super_admin'],
    });
    expect(afterClaims).not.toHaveProperty('act');
    const meAfter = await request('GET', '/api/v2/me', bearer(restored));
    expect(meAfter.json()).toMatchObject({
      roles: ['org_admin', 'super_admin'],
      viewAs: null,
    });

    const twice = await exitView(bearer(restored));
    expect(twice.statusCode).toBe(409);
    expect(twice.json()).toMatchObject({ code: 'VIEW_AS_NOT_ACTIVE' });
  });

  it('returns to no organization when there was none, or when it was deleted during the view', async () => {
    const root = await service.createUser({
      email: service.email('root'),
      platformAdmin: true,
    });
    const session = await service.login(root.email, TEST_PASSWORD);
    expect(session.body.activeOrgId).toBeNull();
    const viewed = await service.createOrganization();

    const first = await startOk(session.headers, {
      orgId: viewed.id,
      role: 'viewer',
    });
    expect(first.viewAs).toMatchObject({
      returnOrgId: null,
      realRoles: ['super_admin'],
    });
    const back = await exitOk(bearer(first.accessToken));
    expect(back).toMatchObject({ activeOrgId: null, viewAs: null });
    expect(decodeJwt(back.accessToken)).toMatchObject({
      org: null,
      roles: ['super_admin'],
    });

    const home = await service.createOrganization();
    const switched = await request(
      'POST',
      '/api/v2/auth/switch-org',
      bearer(back.accessToken),
      { orgId: home.id },
    );
    expect(switched.statusCode).toBe(200);
    const second = await startOk(
      bearer(switched.json<{ accessToken: string }>().accessToken),
      { orgId: viewed.id, role: 'org_admin' },
    );
    expect(second.viewAs.returnOrgId).toBe(home.id);

    // The organization left for the view is deleted meanwhile: the view (in
    // another organization) goes on, and returns to no organization.
    const admin = await service.loginAdmin();
    const deleted = await request(
      'DELETE',
      `/api/v2/organizations/${home.id}`,
      admin.headers,
    );
    expect(deleted.statusCode).toBe(204);
    const me = await request('GET', '/api/v2/me', bearer(second.accessToken));
    expect(me.statusCode).toBe(200);
    expect(me.json()).toMatchObject({
      viewAs: {
        orgId: viewed.id,
        returnOrgId: null,
        realRoles: ['super_admin'],
      },
    });
    const exited = await exitOk(bearer(second.accessToken));
    expect(exited.activeOrgId).toBeNull();
    expect(decodeJwt(exited.accessToken)).toMatchObject({
      org: null,
      roles: ['super_admin'],
    });
  });

  it('returns to no organization when the one left for the view is deleted while the exit runs', async () => {
    const root = await service.createUser({
      email: service.email('racer'),
      platformAdmin: true,
    });
    const session = await service.login(root.email, TEST_PASSWORD);
    const home = await service.createOrganization();
    const viewed = await service.createOrganization();
    const switched = await request(
      'POST',
      '/api/v2/auth/switch-org',
      session.headers,
      { orgId: home.id },
    );
    expect(switched.statusCode, switched.body).toBe(200);
    const view = await startOk(session.headers, {
      orgId: viewed.id,
      role: 'viewer',
    });
    expect(view.viewAs.returnOrgId).toBe(home.id);

    // The exit finds `home`, then its update waits for the row lock of
    // `home`'s deletion, whose commit fails the update's foreign key check:
    // the exit lands in no organization instead of answering 500.
    const exit = await raceOrganizationDeletion(service, home.id, () =>
      exitView(bearer(view.accessToken)),
    );
    expect(exit.statusCode, exit.body).toBe(200);
    const back = exit.json<ViewAsResponse>();
    expect(back).toMatchObject({ activeOrgId: null, viewAs: null });
    expect(decodeJwt(back.accessToken)).toMatchObject({
      org: null,
      roles: ['super_admin'],
    });
    const { rows } = await pool.query<{ n: number }>(
      'SELECT count(*)::int AS n FROM organizations WHERE id = $1',
      [home.id],
    );
    expect(rows[0]?.n).toBe(0);
    expect(await sessionState(sidOf(view.accessToken))).toMatchObject({
      org_id: null,
      view_as_role: null,
      view_as_started_at: null,
      view_as_return_org_id: null,
      revoked_at: null,
    });
    // The session goes on with the own access.
    const me = await request('GET', '/api/v2/me', bearer(back.accessToken));
    expect(me.statusCode).toBe(200);
    expect(me.json()).toMatchObject({
      activeOrgId: null,
      roles: ['super_admin'],
      viewAs: null,
    });
  });

  it('ends a view at its next refresh once the account is no platform admin', async () => {
    const former = await service.createUser({
      email: service.email('demoted'),
      platformAdmin: true,
    });
    const session = await service.login(former.email, TEST_PASSWORD);
    const org = await service.createOrganization();
    await startOk(session.headers, { orgId: org.id, role: 'org_admin' });
    await pool.query(
      'UPDATE users SET is_platform_admin = false WHERE id = $1',
      [former.id],
    );

    const refused = await refresh(session.cookie);
    expect(refused.statusCode).toBe(401);
    expect(refused.json()).toMatchObject({ code: 'INVALID_REFRESH_TOKEN' });
    expect(
      (await sessionState(sidOf(session.accessToken))).revoked_at,
    ).toBeInstanceOf(Date);
  });

  it('records starts and ends in the viewed organization, also when signing out of a view', async () => {
    const org = await service.createOrganization(
      'research',
      'Lembaga Riset Pratinjau',
    );
    const orgAdminUser = await service.createUser({
      email: service.email('org-admin'),
      memberships: [{ orgId: org.id, role: 'org_admin' }],
    });
    const admin = await service.loginAdmin();
    const adminId = idOf(admin);
    const platformOrgId = String(admin.body.activeOrgId);
    const sid = sidOf(admin.accessToken);

    const view = await startOk(admin.headers, {
      orgId: org.id,
      role: 'viewer',
    });
    // Refreshes record nothing.
    expect((await refresh(admin.cookie)).statusCode).toBe(200);
    const exited = await exitOk(bearer(view.accessToken));
    const superAdmin = bearer(exited.accessToken);

    const records = await waitFor(
      async () => {
        const found = await auditLogs(
          superAdmin,
          `?orgId=${org.id}&actionPrefix=auth.view_as`,
        );
        return found.length >= 2 ? found : undefined;
      },
      { timeoutMs: 15_000, message: 'view-as audit records' },
    );
    expect(records).toHaveLength(2);
    const start = records.find(
      (record) => record.action === 'auth.view_as.start',
    );
    const end = records.find((record) => record.action === 'auth.view_as.end');
    expect(start).toMatchObject({
      source: 'auth',
      actorId: adminId,
      actorEmail: TEST_ADMIN.email,
      orgId: org.id,
      orgName: 'Lembaga Riset Pratinjau',
      targetType: 'session',
      targetId: sid,
      meta: { role: 'viewer' },
    });
    expect(end).toMatchObject({
      source: 'auth',
      actorId: adminId,
      orgId: org.id,
      targetType: 'session',
      targetId: sid,
      meta: {
        role: 'viewer',
        reason: 'exit',
        startedAt: view.viewAs.startedAt,
      },
    });
    // The viewed organization's admins read them: they never name the
    // organization the super admin came from and went back to.
    expect(exited.activeOrgId).toBe(platformOrgId);
    for (const record of [start, end]) {
      expect(JSON.stringify(record?.meta), record?.action).not.toContain(
        platformOrgId,
      );
    }

    // The viewed organization's admins see who viewed it.
    const member = await service.login(orgAdminUser.email, TEST_PASSWORD);
    const own = await auditLogs(member.headers, '?actionPrefix=auth.view_as');
    expect(own.map((record) => record.action).sort()).toEqual([
      'auth.view_as.end',
      'auth.view_as.start',
    ]);

    // Signing out of a view ends it, and says so.
    const second = await service.loginAdmin();
    await startOk(second.headers, { orgId: org.id, role: 'fleet_manager' });
    const logout = await service.app.inject({
      method: 'POST',
      url: '/api/v2/auth/logout',
      headers: { cookie: second.cookie, origin: WEB_ORIGIN },
    });
    expect(logout.statusCode).toBe(204);
    const loggedOut = await waitFor(
      async () => {
        const found = await auditLogs(
          superAdmin,
          `?orgId=${org.id}&action=auth.view_as.end`,
        );
        return found.find(
          (record) => record.targetId === sidOf(second.accessToken),
        );
      },
      { timeoutMs: 15_000, message: 'view-as end record of the sign-out' },
    );
    expect(loggedOut).toMatchObject({
      actorId: adminId,
      meta: { role: 'fleet_manager', reason: 'logout' },
    });
    expect(loggedOut.meta).not.toHaveProperty('returnOrgId');
  });
});
