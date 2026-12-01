import { newId } from '@darmawanweb/ais-its-contracts/domain';
import { InjectConfig } from '@darmawanweb/ais-its-nest';
import type { AuditRequest } from '@darmawanweb/ais-its-nest/audit';
import {
  type Counter,
  MetricsService,
} from '@darmawanweb/ais-its-nest/metrics';
import { Injectable, Logger } from '@nestjs/common';

import { AuthErrors } from '../../common/errors.js';
import type { ClientInfo } from '../../common/principals.js';
import type { Config } from '../../config.js';
import type {
  Executor,
  MembershipRow,
  SessionRow,
  UserRow,
} from '../../db/database.js';
import { Transactions } from '../../db/transactions.js';
import { accessRoles } from '../../domain/access-rules.js';
import {
  generateOpaqueToken,
  isOpaqueToken,
  sha256Hex,
} from '../../domain/opaque-token.js';
import {
  decideRefresh,
  type RefreshRejection,
  refreshTokenExpiry,
} from '../../domain/refresh-rotation.js';
import {
  sessionActor,
  sessionOrgAccess,
  sessionRoles,
} from '../../domain/view-as.js';
import { MembershipsRepository } from '../accounts/memberships.repository.js';
import { SessionsRepository } from '../accounts/sessions.repository.js';
import {
  type IssuedAccessToken,
  TokenService,
} from '../tokens/token.service.js';
import { actorOf } from './audit-actor.js';
import { SessionLiveness } from './session-liveness.service.js';
import { viewEndedEntry } from './view-as.audit.js';

/** A new refresh token for the cookie. */
export interface RefreshCookie {
  readonly token: string;
  readonly expiresAt: Date;
}

/** A session opened by a sign-in. */
export interface OpenedSession {
  readonly session: SessionRow;
  readonly access: IssuedAccessToken;
  readonly refresh: RefreshCookie;
}

/** A successful refresh. */
export interface RefreshedSession {
  readonly access: IssuedAccessToken;
  readonly refresh: RefreshCookie;
}

type RefreshOutcome =
  | {
      readonly kind: 'rotated';
      readonly user: UserRow;
      readonly session: SessionRow;
      readonly role: MembershipRow | undefined;
      readonly refresh: RefreshCookie;
    }
  | { readonly kind: 'unknown' }
  | {
      readonly kind: 'refused';
      readonly reason: RefreshRejection;
      readonly revoked: boolean;
      readonly user: UserRow;
      readonly session: SessionRow;
    };

/**
 * Sessions and rotating refresh tokens (spec §8.3): a session is a token
 * family; every refresh consumes the presented token and issues its
 * successor; presenting a consumed token revokes the family
 * (`domain/refresh-rotation.ts`). Roles are recomputed from the memberships
 * at every refresh, so membership changes reach access tokens within
 * `ACCESS_TOKEN_TTL` — except in a view (`POST /auth/view-as`), whose
 * refreshes keep issuing exactly the viewed role while the account is a
 * platform admin (`domain/view-as.ts`).
 */
@Injectable()
export class SessionService {
  private readonly logger = new Logger('Sessions');
  private readonly refreshes: Counter<'outcome'>;

  constructor(
    private readonly transactions: Transactions,
    @InjectConfig() private readonly config: Config,
    private readonly sessions: SessionsRepository,
    private readonly memberships: MembershipsRepository,
    private readonly tokens: TokenService,
    metrics: MetricsService,
    private readonly liveness: SessionLiveness,
  ) {
    this.refreshes = metrics.counter({
      name: 'auth_token_refreshes_total',
      help: 'Refresh token presentations by outcome (rotated, unknown, expired, reuse_detected, …).',
      labelNames: ['outcome'],
    });
  }

  /**
   * Opens a session for a user whose credentials were verified, in the
   * caller's transaction (`tx`, which also records the sign-in).
   */
  async open(
    user: UserRow,
    orgId: string | null,
    client: ClientInfo,
    tx: Executor,
  ): Promise<OpenedSession> {
    const role =
      orgId === null
        ? undefined
        : await this.memberships.find(user.id, orgId, tx);
    const refresh = this.newRefreshToken();
    const session = await this.sessions.create(
      {
        id: newId(),
        userId: user.id,
        orgId,
        ip: client.ip,
        userAgent: client.userAgent,
      },
      {
        id: newId(),
        tokenHash: sha256Hex(refresh.token),
        expiresAt: refresh.expiresAt,
      },
      tx,
    );
    const access = await this.tokens.issueAccessToken({
      userId: user.id,
      sessionId: session.id,
      orgId,
      roles: accessRoles(role?.role ?? null, user.isPlatformAdmin),
      email: user.email,
      name: user.name,
    });
    return { session, access, refresh };
  }

  /**
   * Rotates a refresh token. The rotation and the new access token are one
   * unit: nothing commits unless the access token could be signed.
   *
   * @throws {UnauthorizedError} `INVALID_REFRESH_TOKEN` (unknown, expired,
   *   revoked) or `REFRESH_TOKEN_REUSED` (family revoked).
   * @throws {ForbiddenError} `ACCOUNT_DISABLED`.
   */
  async refresh(
    presented: string | undefined,
    request: AuditRequest,
  ): Promise<RefreshedSession> {
    if (presented === undefined || !isOpaqueToken(presented)) {
      this.refreshes.inc({ outcome: 'missing' });
      throw AuthErrors.invalidRefreshToken();
    }
    const outcome = await this.transactions.run(async ({ tx, audit }) => {
      const rotation = await this.rotateLocked(sha256Hex(presented), tx);
      if (rotation.kind === 'refused' && rotation.reason === 'reuse_detected') {
        // Commits with the revocation of the session (the token family).
        await audit(
          {
            action: 'auth.refresh.reuse_detected',
            targetType: 'session',
            targetId: rotation.session.id,
            orgId: rotation.session.orgId,
            meta: { userId: rotation.user.id },
          },
          undefined,
          request,
        );
      }
      if (rotation.kind !== 'rotated') return rotation;
      // Signed before the rotation commits: when signing fails (no signing
      // key loaded, 503) the rotation rolls back and the presented token
      // stays valid, so the client's retry is not mistaken for a reuse.
      // A view keeps its role and organization (and names its actor).
      const access = await this.tokens.issueAccessToken({
        userId: rotation.user.id,
        sessionId: rotation.session.id,
        orgId: rotation.session.orgId,
        roles: sessionRoles(
          rotation.session,
          rotation.user.isPlatformAdmin,
          rotation.role?.role ?? null,
        ),
        email: rotation.user.email,
        name: rotation.user.name,
        actor: sessionActor(rotation.session, rotation.user.id),
      });
      return { ...rotation, access };
    });
    if (outcome.kind === 'unknown') {
      this.refreshes.inc({ outcome: 'unknown' });
      throw AuthErrors.invalidRefreshToken();
    }
    if (outcome.kind === 'refused') {
      this.refreshes.inc({ outcome: outcome.reason });
      return this.refuse(outcome);
    }
    this.refreshes.inc({ outcome: 'rotated' });
    return { access: outcome.access, refresh: outcome.refresh };
  }

  /**
   * Revokes the session of a refresh token (logout). Unknown tokens are
   * ignored: logging out is idempotent. Signing out of a view also records
   * its end (`auth.view_as.end`, reason `logout`).
   */
  async logout(
    presented: string | undefined,
    request: AuditRequest,
  ): Promise<void> {
    if (presented === undefined || !isOpaqueToken(presented)) return;
    const found = await this.sessions.findByToken(sha256Hex(presented));
    if (found === undefined) return;
    const { session, user } = found;
    await this.transactions.run(async ({ tx, audit }) => {
      // The row as revoked: its organization and view as they were then.
      const revoked = await this.sessions.revoke(session.id, tx);
      if (revoked === undefined) return;
      const actor = actorOf(user, revoked);
      await audit(
        {
          action: 'auth.logout',
          targetType: 'session',
          targetId: revoked.id,
          orgId: revoked.orgId,
        },
        actor,
        request,
      );
      if (revoked.viewAsRole !== null) {
        await audit(viewEndedEntry(revoked, 'logout'), actor, request);
      }
    });
    this.liveness.forget(session.id);
  }

  private newRefreshToken(now: Date = new Date()): RefreshCookie {
    return {
      token: generateOpaqueToken(),
      expiresAt: refreshTokenExpiry(now, this.config.REFRESH_TOKEN_TTL_DAYS),
    };
  }

  /** The rotation decision and its writes, inside the transaction. */
  private async rotateLocked(
    tokenHash: string,
    tx: Executor,
  ): Promise<RefreshOutcome> {
    const context = await this.sessions.lockToken(tokenHash, tx);
    if (context === undefined) return { kind: 'unknown' };
    const { token, session, user } = context;
    // A view is backed by the platform role, never by a membership.
    const membership =
      session.orgId === null || session.viewAsRole !== null
        ? undefined
        : await this.memberships.find(user.id, session.orgId, tx);
    const decision = decideRefresh(
      {
        usedAt: token.usedAt,
        expiresAt: token.expiresAt,
        sessionRevokedAt: session.revokedAt,
        userStatus: user.status,
        orgAccess: sessionOrgAccess(
          session,
          user.isPlatformAdmin,
          membership !== undefined,
        ),
      },
      new Date(),
    );
    switch (decision.action) {
      case 'rotate': {
        const refresh = this.newRefreshToken();
        await this.sessions.rotate(
          token.id,
          {
            id: newId(),
            sessionId: session.id,
            tokenHash: sha256Hex(refresh.token),
            expiresAt: refresh.expiresAt,
          },
          tx,
        );
        return { kind: 'rotated', user, session, role: membership, refresh };
      }
      case 'revoke_family':
        await this.sessions.revoke(session.id, tx);
        return {
          kind: 'refused',
          reason: decision.reason,
          revoked: true,
          user,
          session,
        };
      case 'reject':
        return {
          kind: 'refused',
          reason: decision.reason,
          revoked: false,
          user,
          session,
        };
    }
  }

  /**
   * Reports a refused refresh (after the revocation and, for a reuse, its
   * audit record committed).
   */
  private refuse(outcome: Extract<RefreshOutcome, { kind: 'refused' }>): never {
    const { user, session, reason } = outcome;
    // Its access tokens stop at once on this replica (others: within the
    // liveness cache time).
    this.liveness.forget(session.id);
    if (reason === 'reuse_detected') {
      this.logger.warn(
        `Refresh token reuse detected: session ${session.id} of user ${user.id} revoked`,
      );
      throw AuthErrors.refreshTokenReused();
    }
    if (reason === 'account_inactive' && user.status === 'disabled')
      throw AuthErrors.accountDisabled();
    throw AuthErrors.invalidRefreshToken();
  }
}
