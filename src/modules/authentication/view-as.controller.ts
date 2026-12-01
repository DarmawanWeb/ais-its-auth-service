import {
  CurrentPrincipal,
  type Principal,
  RequirePlatformAdmin,
} from '@darmawanweb/ais-its-nest/auth';
import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Req,
} from '@nestjs/common';
import {
  ApiConflictResponse,
  ApiForbiddenResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
  ApiUnprocessableEntityResponse,
} from '@nestjs/swagger';
import type { FastifyRequest } from 'fastify';

import { ViewAsService } from '../sessions/view-as.service.js';
import { StartViewAsDto, ViewAsResponseDto } from './dto/auth.dto.js';

/**
 * View-as of super admins: `/api/v2/auth/view-as` (README, _API_). The view
 * is state of the session, so the refresh cookie stays as it is and every
 * refresh keeps the viewed role until the exit.
 */
@ApiTags('auth')
@Controller('auth/view-as')
export class ViewAsController {
  constructor(private readonly views: ViewAsService) {}

  @Post()
  @RequirePlatformAdmin()
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'View the platform as an organization role (super_admin): org_admin, fleet_manager, authority or viewer of one organization',
    description:
      'Turns the session into a view: the returned access token, and every refresh until POST /auth/view-as/exit, carries exactly the viewed role in the viewed organization (sub stays the caller; act.sub, RFC 8693, names the caller too), so every service enforces that role. ' +
      'A view is the real role, not a read-only preview: whatever the viewed role may change (e.g. member invitations, API keys) is changed for real and audited under the caller; say so wherever the view is shown. ' +
      'Requires a platform administrator (super_admin): other users — and the tokens of a view, so views do not nest — get 403 PLATFORM_ADMIN_REQUIRED. ' +
      'A session that already is a view gets 409 VIEW_AS_ACTIVE (exit first); POST /auth/switch-org answers 409 VIEW_AS_ACTIVE during a view. Recorded as auth.view_as.start in the viewed organization.',
  })
  @ApiOkResponse({ type: ViewAsResponseDto })
  @ApiForbiddenResponse({
    description: 'PLATFORM_ADMIN_REQUIRED, ACCOUNT_DISABLED',
  })
  @ApiNotFoundResponse({ description: 'ORGANIZATION_NOT_FOUND' })
  @ApiConflictResponse({ description: 'VIEW_AS_ACTIVE' })
  @ApiUnprocessableEntityResponse({
    description:
      'ROLE_NOT_GRANTABLE (authority outside organizations of kind authority)',
  })
  async start(
    @Body() body: StartViewAsDto,
    @CurrentPrincipal() principal: Principal,
    @Req() request: FastifyRequest,
  ): Promise<ViewAsResponseDto> {
    return new ViewAsResponseDto(
      await this.views.start(
        principal,
        { orgId: body.orgId, role: body.role },
        request,
      ),
    );
  }

  @Post('exit')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Leave the view: an access token with the own access again, in the same session',
    description:
      "Any access token of the session (normally the view's own). The organization active before the view becomes active again (null when it was none or no longer exists, also when it is deleted during the exit) with the roles the account holds there now (e.g. super_admin). Recorded as auth.view_as.end (reason exit) in the viewed organization.",
  })
  @ApiOkResponse({ type: ViewAsResponseDto })
  @ApiConflictResponse({ description: 'VIEW_AS_NOT_ACTIVE' })
  async exit(
    @CurrentPrincipal() principal: Principal,
    @Req() request: FastifyRequest,
  ): Promise<ViewAsResponseDto> {
    return new ViewAsResponseDto(await this.views.exit(principal, request));
  }
}
