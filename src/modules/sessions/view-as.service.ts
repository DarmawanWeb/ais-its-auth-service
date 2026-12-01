import type { OrgRole, Role } from '@darmawanweb/ais-its-contracts/auth';
import type { DomainError } from '@darmawanweb/ais-its-nest';
import type { AuditRequest } from '@darmawanweb/ais-its-nest/audit';
import type { Principal } from '@darmawanweb/ais-its-nest/auth';
import { Injectable } from '@nestjs/common';

import { AuthErrors } from '../../common/errors.js';
import { requireUser } from '../../common/principals.js';
import type {
  Executor,
  OrganizationRow,
  SessionRow,
  UserRow,
} from '../../db/database.js';
import {
  type AuditedTransaction,
  Transactions,
} from '../../db/transactions.js';
import {
  sessionActor,
  sessionRoles,
  type ViewAsRefusal,
  viewAsRefusal,
  type ViewExit,
  viewExit,
} from '../../domain/view-as.js';
import { MembershipsRepository } from '../accounts/memberships.repository.js';
import { OrganizationsRepository } from '../accounts/organizations.repository.js';
import {
  isMissingSessionOrganization,
  SessionsRepository,
} from '../accounts/sessions.repository.js';
import { UsersRepository } from '../accounts/users.repository.js';
import {
  type IssuedAccessToken,
  TokenService,
} from '../tokens/token.service.js';
import { viewEndedEntry, viewStartedEntry } from './view-as.audit.js';

/** A view of a session (`GET /me` `viewAs`, the start's answer). */
export interface ViewState {
  /** The viewed role: the only role of the session's access tokens. */
  readonly role: OrgRole;
  /** The viewed organization: the active organization of those tokens. */
  readonly organization: OrganizationRow;
  /** Roles of the account outside the view: those of the token the exit returns. */
  readonly realRoles: Role[];
  /** The organization the exit makes active again (`null`: none). */
  readonly returnOrgId: string | null;
  readonly startedAt: Date;
}

/** Result of starting or leaving a view. */
export interface ViewAsChange {
  readonly access: IssuedAccessToken;
  readonly activeOrgId: string | null;
  /** The view after the change; `null` after an exit. */
  readonly view: ViewState | null;
}

/** What a super admin asks to view. */
export interface ViewAsTarget {
  readonly orgId: string;
  readonly role: OrgRole;
}

/**
 * View-as (`POST /auth/view-as`, `POST /auth/view-as/exit`): a super admin
 * previews the platform as an organization role (`domain/view-as.ts`). The
 * view is state of the session (`sessions.view_as_*`), so every refresh
 * keeps issuing the viewed role (`SessionService.refresh`) until the exit
 * restores the super admin's own access in the same session; the refresh
 * cookie is not touched. Start and end are audited in the viewed
 * organization (`auth.view_as.start` / `auth.view_as.end`).
 */
@Injectable()
export class ViewAsService {
  constructor(
    private readonly transactions: Transactions,
    private readonly sessions: SessionsRepository,
    private readonly users: UsersRepository,
    private readonly organizations: OrganizationsRepository,
    private readonly memberships: MembershipsRepository,
    private readonly tokens: TokenService,
  ) {}

  /**
   * Turns the caller's session into a view of `target` and returns its first
   * token: `sub` = the caller, `org` = the viewed organization, `roles` =
   * exactly the viewed role, `act: { sub }` = the caller.
   *
   * @throws {UnauthorizedError} `INVALID_REFRESH_TOKEN` when the session ended.
   * @throws {ForbiddenError} `ACCOUNT_DISABLED`, `PLATFORM_ADMIN_REQUIRED` (the
   *   account is no platform admin any more).
   * @throws {ConflictError} `VIEW_AS_ACTIVE` when the session already is a view.
   * @throws {NotFoundError} `ORGANIZATION_NOT_FOUND`.
   * @throws {DomainError} `422 ROLE_NOT_GRANTABLE` (`authority` outside organizations of kind `authority`).
   */
  async start(
    principal: Principal,
    target: ViewAsTarget,
    request: AuditRequest,
  ): Promise<ViewAsChange> {
    const actor = requireUser(principal);
    return this.transactions.run(async ({ tx, audit }) => {
      // The organization first, then the session: the lock order of an
      // organization's deletion (which revokes its sessions), so the two
      // never deadlock. The share lock also keeps its kind (which decides the
      // grantable roles) until the view commits, as for membership writes.
      const organization = await this.organizations.lockForShare(
        target.orgId,
        tx,
      );
      const session = await this.lockSession(actor.sessionId, actor.id, tx);
      const user = await this.account(actor.id, tx);
      const refusal = viewAsRefusal({
        isPlatformAdmin: user.isPlatformAdmin,
        userStatus: user.status,
        viewing: session.viewAsRole !== null,
        orgKind: organization?.kind ?? null,
        role: target.role,
      });
      if (refusal !== null) throw startRefused(refusal, target, organization);
      if (organization === undefined)
        throw AuthErrors.organizationNotFound(target.orgId);
      const view = await this.sessions.startView(
        session.id,
        {
          orgId: organization.id,
          role: target.role,
          returnOrgId: session.orgId,
        },
        tx,
      );
      if (view === undefined) throw AuthErrors.viewAsActive();
      // Signed inside the transaction: when signing fails (no key loaded)
      // the session stays as it was and nothing is recorded.
      const access = await this.tokens.issueAccessToken({
        userId: user.id,
        sessionId: view.id,
        orgId: view.orgId,
        roles: sessionRoles(view, user.isPlatformAdmin, null),
        email: user.email,
        name: user.name,
        actor: sessionActor(view, user.id),
      });
      await audit(viewStartedEntry(view), actor, request);
      return {
        access,
        activeOrgId: organization.id,
        view: await this.describe(
          { ...view, viewAsRole: target.role },
          organization,
          user,
          tx,
        ),
      };
    });
  }

  /**
   * Ends the view of the caller's session (any token of it, normally the
   * view's own) and returns a token with the account's own access: the
   * organization active before the view when it still exists and the
   * account may still enter it — none otherwise, also when it is deleted
   * while the exit runs —, with the roles recomputed from the database
   * (`viewExit`): never more than the account holds now.
   *
   * @throws {UnauthorizedError} `INVALID_REFRESH_TOKEN` when the session ended.
   * @throws {ConflictError} `VIEW_AS_NOT_ACTIVE` when the session is no view.
   * @throws {ForbiddenError} `ACCOUNT_DISABLED`.
   */
  async exit(
    principal: Principal,
    request: AuditRequest,
  ): Promise<ViewAsChange> {
    const actor = requireUser(principal);
    return this.transactions.run(async (transaction) => {
      const { tx, audit } = transaction;
      const session = await this.lockSession(actor.sessionId, actor.id, tx);
      if (session.viewAsRole === null) throw AuthErrors.viewAsNotActive();
      const user = await this.account(actor.id, tx);
      if (user.status !== 'active') throw AuthErrors.accountDisabled();
      // Read without a lock: an exit holds its session's lock, and an
      // organization's deletion locks the organization before its sessions
      // (`endView` handles a deletion that commits meanwhile).
      const returnOrg =
        session.viewAsReturnOrgId === null
          ? undefined
          : await this.organizations.findById(session.viewAsReturnOrgId, tx);
      const membership =
        returnOrg === undefined
          ? undefined
          : await this.memberships.find(user.id, returnOrg.id, tx);
      const { ended, back } = await this.endView(
        session.id,
        viewExit(
          returnOrg?.id ?? null,
          user.isPlatformAdmin,
          membership?.role ?? null,
        ),
        user.isPlatformAdmin,
        transaction,
      );
      if (ended === undefined) throw AuthErrors.viewAsNotActive();
      const access = await this.tokens.issueAccessToken({
        userId: user.id,
        sessionId: ended.id,
        orgId: back.orgId,
        roles: back.roles,
        email: user.email,
        name: user.name,
      });
      await audit(viewEndedEntry(session, 'exit'), actor, request);
      return { access, activeOrgId: back.orgId, view: null };
    });
  }

  /**
   * The view of the caller's session (`GET /me`), from the session row —
   * the state every refresh follows —, or `null` when it is no view.
   */
  async current(principal: Principal): Promise<ViewState | null> {
    const actor = requireUser(principal);
    const session = await this.sessions.findActive(actor.sessionId);
    if (
      session?.userId !== actor.id ||
      session.viewAsRole === null ||
      session.orgId === null
    )
      return null;
    const [user, organization] = await Promise.all([
      this.users.findById(actor.id),
      this.organizations.findById(session.orgId),
    ]);
    if (user === undefined || organization === undefined) return null;
    return this.describe(
      { ...session, viewAsRole: session.viewAsRole },
      organization,
      user,
    );
  }

  /** The view of a session row, with the access the exit would restore. */
  private async describe(
    view: SessionRow & { readonly viewAsRole: OrgRole },
    organization: OrganizationRow,
    user: UserRow,
    executor?: Executor,
  ): Promise<ViewState> {
    const returnOrg =
      view.viewAsReturnOrgId === null
        ? undefined
        : await this.organizations.findById(view.viewAsReturnOrgId, executor);
    const membership =
      returnOrg === undefined
        ? undefined
        : await this.memberships.find(user.id, returnOrg.id, executor);
    const back = viewExit(
      returnOrg?.id ?? null,
      user.isPlatformAdmin,
      membership?.role ?? null,
    );
    return {
      role: view.viewAsRole,
      organization,
      realRoles: back.roles,
      returnOrgId: back.orgId,
      startedAt: view.viewAsStartedAt ?? view.lastUsedAt,
    };
  }

  /**
   * Ends the view of the locked session `sessionId`, returning to `back` —
   * or to no organization when `back.orgId` has been deleted since the exit
   * read it: the deletion commits while the foreign key check of the update
   * waits for its row lock, so the update fails; it is undone to a savepoint
   * and redone without an organization, as for an organization deleted
   * before the exit. No lock on that organization prevents the race
   * instead: a deletion locks the organization and then its sessions
   * (`revokeOfOrg`), so a lock taken after the session's could deadlock
   * with it when that organization is also the viewed one.
   *
   * @returns the session row after the end (`undefined`: revoked, or no
   *   view) and where it returned to.
   */
  private async endView(
    sessionId: string,
    back: ViewExit,
    isPlatformAdmin: boolean,
    { tx, savepoint }: AuditedTransaction,
  ): Promise<{
    readonly ended: SessionRow | undefined;
    readonly back: ViewExit;
  }> {
    const { orgId } = back;
    if (orgId === null)
      return { ended: await this.sessions.endView(sessionId, null, tx), back };
    try {
      const ended = await savepoint(() =>
        this.sessions.endView(sessionId, orgId, tx),
      );
      return { ended, back };
    } catch (error) {
      if (!isMissingSessionOrganization(error)) throw error;
      const nowhere = viewExit(null, isPlatformAdmin, null);
      return {
        ended: await this.sessions.endView(sessionId, nowhere.orgId, tx),
        back: nowhere,
      };
    }
  }

  /** The caller's active session, locked for the transaction. */
  private async lockSession(
    sessionId: string,
    userId: string,
    tx: Executor,
  ): Promise<SessionRow> {
    const session = await this.sessions.lockActive(sessionId, userId, tx);
    if (session === undefined) {
      throw AuthErrors.invalidRefreshToken(
        'The session was revoked; sign in again',
      );
    }
    return session;
  }

  private async account(id: string, tx: Executor): Promise<UserRow> {
    const user = await this.users.findById(id, tx);
    if (user === undefined) throw AuthErrors.userNotFound(id);
    return user;
  }
}

/** The problem of a refused start. */
function startRefused(
  refusal: ViewAsRefusal,
  target: ViewAsTarget,
  organization: OrganizationRow | undefined,
): DomainError {
  switch (refusal) {
    case 'account_inactive':
      return AuthErrors.accountDisabled();
    case 'not_platform_admin':
      return AuthErrors.platformAdminRequired();
    case 'already_viewing':
      return AuthErrors.viewAsActive();
    case 'organization_not_found':
      return AuthErrors.organizationNotFound(target.orgId);
    case 'role_not_grantable':
      return AuthErrors.roleNotGrantable(
        target.role,
        organization?.kind ?? 'unknown',
      );
  }
}
