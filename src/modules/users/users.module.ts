import { Module } from '@nestjs/common';

import { AccountsModule } from '../accounts/accounts.module.js';
import { SessionsModule } from '../sessions/sessions.module.js';
import { MeController, UsersController } from './users.controller.js';
import { UsersService } from './users.service.js';

/** `/me` (with the session's view, `SessionsModule`) and the user directory `/users`. */
@Module({
  imports: [AccountsModule, SessionsModule],
  controllers: [MeController, UsersController],
  providers: [UsersService],
})
export class UsersModule {}
