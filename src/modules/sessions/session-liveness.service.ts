import { UnauthorizedError } from '@darmawanweb/ais-its-nest';
import { sanitizeError } from '@darmawanweb/ais-its-nest/db';
import {
  type Counter,
  MetricsService,
} from '@darmawanweb/ais-its-nest/metrics';
import { Injectable, Logger } from '@nestjs/common';

import { SessionsRepository } from '../accounts/sessions.repository.js';

/** How long a session found active is not looked up again (ms). */
export const SESSION_CHECK_CACHE_MS = 5_000;

/** Most sessions remembered as active at once (oldest forgotten first). */
export const SESSION_CHECK_CACHE_SIZE = 10_000;

const ENDED = 'The session of this token has ended';

/**
 * Whether the session (`sid`) of a verified access token is still active,
 * for the routes this service serves itself and for the gateway's
 * `forwardAuth` (`GET /auth/verify`): access tokens are verified
 * statelessly (spec §8.2), so without this check the token of a session
 * that ended — logout, `DELETE /auth/sessions/:id`, refresh token reuse
 * (the family revoked because a token was stolen), a disabled account, a
 * removed member, a deleted organization — would keep working for the rest
 * of its lifetime (`ACCESS_TOKEN_TTL`). The sessions table is the source of
 * truth (consistent across replicas, nothing to write on revocation);
 * sessions found active are remembered for {@link SESSION_CHECK_CACHE_MS},
 * so a map pan's burst of tile requests costs one lookup and an ending
 * reaches this replica within that time. A session row that is gone
 * (account deleted, housekeeping) counts as ended. The other services keep
 * verifying tokens statelessly: there a token outlives its session until
 * it expires (README, _Security notes_).
 *
 * A database failure does not refuse the token (the signature and expiry
 * were verified; the check is a second line, and `/auth/verify` must not
 * take the tiles down with the database): it is logged and counted
 * (`auth_session_checks_total{outcome="error"}`).
 */
@Injectable()
export class SessionLiveness {
  private readonly logger = new Logger('SessionLiveness');
  private readonly checks: Counter<'outcome'>;
  /** Session id → time (ms) until which it counts as active without a lookup. */
  private readonly active = new Map<string, number>();

  constructor(
    private readonly sessions: SessionsRepository,
    metrics: MetricsService,
  ) {
    this.checks = metrics.counter({
      name: 'auth_session_checks_total',
      help: 'Session checks of verified access tokens that were looked up, by outcome (active, ended, error).',
      labelNames: ['outcome'],
    });
  }

  /**
   * Resolves when session `sessionId` is active.
   *
   * @throws {UnauthorizedError} `401` (`invalid_token`) when it has ended.
   */
  async assertActive(sessionId: string): Promise<void> {
    const now = Date.now();
    const until = this.active.get(sessionId);
    if (until !== undefined && until > now) return;
    this.active.delete(sessionId);
    let found: boolean;
    try {
      found = (await this.sessions.findActive(sessionId)) !== undefined;
    } catch (error) {
      this.checks.inc({ outcome: 'error' });
      this.logger.warn({
        msg: `Session ${sessionId} could not be checked; the token stays accepted`,
        err: sanitizeError(error),
      });
      return;
    }
    if (!found) {
      this.checks.inc({ outcome: 'ended' });
      throw new UnauthorizedError(ENDED, {
        challenge: `Bearer error="invalid_token", error_description="${ENDED}"`,
      });
    }
    this.checks.inc({ outcome: 'active' });
    if (this.active.size >= SESSION_CHECK_CACHE_SIZE) {
      const oldest = this.active.keys().next();
      if (oldest.done !== true) this.active.delete(oldest.value);
    }
    this.active.set(sessionId, now + SESSION_CHECK_CACHE_MS);
  }

  /** Forgets a session this replica just ended, so its tokens stop at once here. */
  forget(sessionId: string): void {
    this.active.delete(sessionId);
  }
}
