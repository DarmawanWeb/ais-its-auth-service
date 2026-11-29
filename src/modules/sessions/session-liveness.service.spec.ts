import type { MetricsService } from '@darmawanweb/ais-its-nest/metrics';
import { Logger } from '@nestjs/common';
import { DrizzleQueryError } from 'drizzle-orm/errors';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { SessionsRepository } from '../accounts/sessions.repository.js';
import {
  SESSION_CHECK_CACHE_MS,
  SESSION_CHECK_CACHE_SIZE,
  SessionLiveness,
} from './session-liveness.service.js';

const SID = '0192f3a4-5b6c-7d8e-9f01-23456789abcd';

function setup(findActive: (id: string) => Promise<unknown>) {
  const inc = vi.fn();
  const sessions = { findActive: vi.fn(findActive) };
  const liveness = new SessionLiveness(
    sessions as unknown as SessionsRepository,
    { counter: () => ({ inc }) } as unknown as MetricsService,
  );
  return { liveness, sessions, inc };
}

describe('SessionLiveness', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('accepts an active session and looks it up again only after the cache time', async () => {
    const { liveness, sessions, inc } = setup(() =>
      Promise.resolve({ id: SID }),
    );
    await liveness.assertActive(SID);
    await liveness.assertActive(SID);
    expect(sessions.findActive).toHaveBeenCalledTimes(1);
    expect(inc).toHaveBeenCalledWith({ outcome: 'active' });
    vi.advanceTimersByTime(SESSION_CHECK_CACHE_MS + 1);
    await liveness.assertActive(SID);
    expect(sessions.findActive).toHaveBeenCalledTimes(2);
  });

  it('refuses the token of a revoked or vanished session with 401 invalid_token', async () => {
    const { liveness, inc } = setup(() => Promise.resolve(undefined));
    const refused = liveness.assertActive(SID);
    await expect(refused).rejects.toMatchObject({
      code: 'UNAUTHORIZED',
      status: 401,
    });
    const error: unknown = await refused.catch((caught: unknown) => caught);
    expect(
      (error as { headers?: Record<string, string> }).headers?.[
        'WWW-Authenticate'
      ],
    ).toContain('invalid_token');
    expect(inc).toHaveBeenCalledWith({ outcome: 'ended' });
  });

  it('looks a session up at once after this replica forgot it', async () => {
    let active = true;
    const { liveness, sessions } = setup(() =>
      Promise.resolve(active ? { id: SID } : undefined),
    );
    await liveness.assertActive(SID);
    active = false;
    liveness.forget(SID);
    await expect(liveness.assertActive(SID)).rejects.toMatchObject({
      status: 401,
    });
    expect(sessions.findActive).toHaveBeenCalledTimes(2);
  });

  it('keeps accepting verified tokens when the database fails (counted, not cached)', async () => {
    const warn = vi
      .spyOn(Logger.prototype, 'warn')
      .mockImplementation(() => undefined);
    const { liveness, sessions, inc } = setup(() =>
      Promise.reject(
        new DrizzleQueryError(
          'select … from "auth"."sessions" where "id" = $1',
          ['secret-sid'],
          Object.assign(new Error('connection refused'), { code: '08006' }),
        ),
      ),
    );
    await expect(liveness.assertActive(SID)).resolves.toBeUndefined();
    await liveness.assertActive(SID);
    expect(warn).toHaveBeenCalledTimes(2);
    const logged = warn.mock.calls[0]?.[0] as {
      err: Error & { params?: unknown };
    };
    expect(logged.err.message).not.toContain('secret-sid');
    expect(logged.err.params).toBeUndefined();
    warn.mockRestore();
    expect(sessions.findActive).toHaveBeenCalledTimes(2);
    expect(inc).toHaveBeenCalledWith({ outcome: 'error' });
  });

  it('remembers at most SESSION_CHECK_CACHE_SIZE sessions, forgetting the oldest', async () => {
    const { liveness, sessions } = setup((id) => Promise.resolve({ id }));
    for (let index = 0; index <= SESSION_CHECK_CACHE_SIZE; index += 1)
      await liveness.assertActive(`session-${index}`);
    sessions.findActive.mockClear();
    await liveness.assertActive(`session-${SESSION_CHECK_CACHE_SIZE}`);
    expect(sessions.findActive).not.toHaveBeenCalled();
    await liveness.assertActive('session-0');
    expect(sessions.findActive).toHaveBeenCalledTimes(1);
  });
});
