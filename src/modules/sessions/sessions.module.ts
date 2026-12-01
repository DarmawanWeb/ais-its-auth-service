import { Module } from '@nestjs/common';
import { APP_INTERCEPTOR } from '@nestjs/core';

import { AccountsModule } from '../accounts/accounts.module.js';
import { TokensModule } from '../tokens/tokens.module.js';
import { AccountSessionsService } from './account-sessions.service.js';
import { SessionLivenessInterceptor } from './session-liveness.interceptor.js';
import { SessionLiveness } from './session-liveness.service.js';
import { SessionService } from './session.service.js';
import { ViewAsService } from './view-as.service.js';

/**
 * Sessions, rotating refresh tokens, the user's own session management and
 * super admins' views (view-as).
 */
@Module({
  imports: [AccountsModule, TokensModule],
  providers: [
    SessionService,
    AccountSessionsService,
    ViewAsService,
    SessionLiveness,
    { provide: APP_INTERCEPTOR, useClass: SessionLivenessInterceptor },
  ],
  exports: [
    SessionService,
    AccountSessionsService,
    ViewAsService,
    SessionLiveness,
  ],
})
export class SessionsModule {}
