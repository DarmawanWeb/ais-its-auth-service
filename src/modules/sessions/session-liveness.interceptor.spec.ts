import {
  setRequestPrincipal,
  UserPrincipal,
} from '@darmawanweb/ais-its-nest/auth';
import type { CallHandler, ExecutionContext } from '@nestjs/common';
import { lastValueFrom, of } from 'rxjs';
import { describe, expect, it, vi } from 'vitest';

import { SessionLivenessInterceptor } from './session-liveness.interceptor.js';
import type { SessionLiveness } from './session-liveness.service.js';

function contextOf(request: object, type = 'http'): ExecutionContext {
  return {
    getType: () => type,
    switchToHttp: () => ({ getRequest: () => request }),
  } as unknown as ExecutionContext;
}

describe('SessionLivenessInterceptor', () => {
  const handler: CallHandler = { handle: () => of('handled') };

  it('runs the handler only after the session of a user principal was found active', async () => {
    const assertActive = vi.fn(() => Promise.resolve());
    const interceptor = new SessionLivenessInterceptor({
      assertActive,
    } as unknown as SessionLiveness);
    const request = {};
    setRequestPrincipal(
      request,
      new UserPrincipal({
        id: '0192f3a4-5b6c-7d8e-9f01-23456789abcd',
        sessionId: '0192f3a4-5b6c-7d8e-9f01-23456789abce',
        orgId: null,
        roles: [],
        email: 'siti@example.com',
        name: 'Siti',
      }),
    );
    await expect(
      lastValueFrom(interceptor.intercept(contextOf(request), handler)),
    ).resolves.toBe('handled');
    expect(assertActive).toHaveBeenCalledWith(
      '0192f3a4-5b6c-7d8e-9f01-23456789abce',
    );

    assertActive.mockRejectedValueOnce(new Error('ended'));
    const handle = vi.fn(() => of('handled'));
    await expect(
      lastValueFrom(interceptor.intercept(contextOf(request), { handle })),
    ).rejects.toThrow('ended');
    expect(handle).not.toHaveBeenCalled();
  });

  it('passes requests without a user principal and non-HTTP calls unchanged', async () => {
    const assertActive = vi.fn(() => Promise.resolve());
    const interceptor = new SessionLivenessInterceptor({
      assertActive,
    } as unknown as SessionLiveness);
    await lastValueFrom(interceptor.intercept(contextOf({}), handler));
    await lastValueFrom(interceptor.intercept(contextOf({}, 'rpc'), handler));
    expect(assertActive).not.toHaveBeenCalled();
  });
});
