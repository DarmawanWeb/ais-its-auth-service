import { getMethod, METHODS } from '@darmawanweb/ais-its-contracts/references';
import { describe, expect, it } from 'vitest';

import { IMPLEMENTED_METHOD_IDS } from './implemented-methods.js';

describe('IMPLEMENTED_METHOD_IDS', () => {
  it('lists only methods of the contracts catalog, marked implemented', () => {
    expect(
      IMPLEMENTED_METHOD_IDS.filter((id) => getMethod(id) === undefined),
    ).toEqual([]);
    expect(
      IMPLEMENTED_METHOD_IDS.filter(
        (id) => getMethod(id)?.status !== 'implemented',
      ),
    ).toEqual([]);
    expect(new Set(IMPLEMENTED_METHOD_IDS).size).toBe(
      IMPLEMENTED_METHOD_IDS.length,
    );
  });

  it('lists every security method of the catalog: the 12 of auth and the API key hash of contracts', () => {
    const security = METHODS.filter((method) =>
      method.id.startsWith('security.'),
    );
    expect(
      security
        .filter((method) => method.implementedBy?.service === 'auth')
        .map((method) => method.id)
        .filter((id) => !IMPLEMENTED_METHOD_IDS.includes(id)),
    ).toEqual([]);
    expect([...IMPLEMENTED_METHOD_IDS].sort()).toEqual(
      security.map((method) => method.id).sort(),
    );
    expect(IMPLEMENTED_METHOD_IDS).toHaveLength(13);
  });
});
