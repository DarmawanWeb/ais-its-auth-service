import { ForbiddenError } from '@darmawanweb/ais-its-nest';
import type { Principal, UserPrincipal } from '@darmawanweb/ais-its-nest/auth';
import { clientIp } from '@darmawanweb/ais-its-nest/http';

/**
 * The user behind a request. The auth service accepts no API keys on its
 * routes (`AuthModule.forRoot({ apiKeys: false })`), so this only guards the
 * type; a key principal would be refused with `403`.
 */
export function requireUser(principal: Principal): UserPrincipal {
  if (principal.kind !== 'user') {
    throw new ForbiddenError('This operation needs a signed-in user');
  }
  return principal;
}

/** Client facts of a request recorded with sessions. */
export interface ClientInfo {
  /** A valid IPv4/IPv6 address (`sessions.ip` is `inet`), else `null`. */
  readonly ip: string | null;
  readonly userAgent: string | null;
}

/** The request facts {@link clientInfo} reads. */
export interface ClientRequestFacts {
  readonly ip?: string | undefined;
  readonly headers?:
    Readonly<Record<string, string | string[] | undefined>> | undefined;
}

/** Longest stored user agent (`sessions.user_agent`). */
const USER_AGENT_MAX_LENGTH = 512;

/**
 * The client IP (`X-Forwarded-For` from trusted proxies only, see
 * `TRUSTED_PROXIES`), normalized by the kit's `clientIp` (ports, brackets
 * and IPv6 zone ids stripped, `null` for anything that is not an address,
 * the same rule `AuditService` applies to audit ips), and the user agent.
 * Sessions and every throttle key use this value.
 * @method security.client_ip
 */
export function clientInfo(request: ClientRequestFacts): ClientInfo {
  const agent = request.headers?.['user-agent'];
  const userAgent =
    typeof agent === 'string' && agent !== ''
      ? agent.slice(0, USER_AGENT_MAX_LENGTH)
      : null;
  return { ip: clientIp(request.ip), userAgent };
}
