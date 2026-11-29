import { getRequestPrincipal } from '@darmawanweb/ais-its-nest/auth';
import {
  type CallHandler,
  type ExecutionContext,
  Injectable,
  type NestInterceptor,
} from '@nestjs/common';
import { from, type Observable, switchMap } from 'rxjs';

import { SessionLiveness } from './session-liveness.service.js';

/**
 * Global interceptor (after the kit's `AuthGuard`, before the handler):
 * refuses the routes of this service to user access tokens whose session
 * has ended ({@link SessionLiveness}), so a token that outlives its session
 * cannot change passwords, MFA, members or API keys. API keys, internal
 * calls and public routes have no session and pass unchanged.
 */
@Injectable()
export class SessionLivenessInterceptor implements NestInterceptor {
  constructor(private readonly liveness: SessionLiveness) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    if (context.getType() !== 'http') return next.handle();
    const principal = getRequestPrincipal(
      context.switchToHttp().getRequest<object>(),
    );
    if (principal?.kind !== 'user') return next.handle();
    return from(this.liveness.assertActive(principal.sessionId)).pipe(
      switchMap(() => next.handle()),
    );
  }
}
