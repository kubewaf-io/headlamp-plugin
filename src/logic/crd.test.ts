/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { KINDS, SECLANG_GROUP, WAF_GROUP } from '../kinds';
import {
  crdInstalled,
  CrdState,
  discoveryPath,
  loadCrdState,
  resourceNamesFromDiscovery,
} from './crd';

const WAF_PATH = discoveryPath(WAF_GROUP);
const SECLANG_PATH = discoveryPath(SECLANG_GROUP);

const WAF_RESOURCES = [
  'wafpolicies',
  'rulesets',
  'crs',
  'includes',
  'exclusions',
  'crowdseccollections',
];
const SECLANG_RESOURCES = ['secrules', 'secactions'];

function apiResourceList(group: string, names: string[], extras: string[] = []) {
  return {
    kind: 'APIResourceList',
    apiVersion: 'v1',
    groupVersion: `${group}/v1alpha1`,
    resources: [...names, ...extras].map(name => ({
      name,
      namespaced: true,
      kind: name,
      verbs: ['get', 'list'],
    })),
  };
}

function httpError(status: number, message = `HTTP ${status}`): Error & { status: number } {
  const error = new Error(message) as Error & { status: number };
  error.status = status;
  return error;
}

function requestFrom(
  handlers: Record<string, () => Promise<unknown> | unknown>
): (path: string) => Promise<unknown> {
  return async (path: string) => {
    const handler = handlers[path];
    if (!handler) {
      throw new Error(`unexpected discovery path ${path}`);
    }
    return handler();
  };
}

function installedMap(state: CrdState): Record<string, boolean | undefined> {
  const result: Record<string, boolean | undefined> = {};
  for (const kind of KINDS) {
    result[kind.crdName] = crdInstalled(state, kind.crdName);
  }
  return result;
}

function missingBanner(state: CrdState): 'all' | 'partial' | 'none' {
  if (state.loading) {
    return 'none';
  }
  const missing = KINDS.filter(kind => crdInstalled(state, kind.crdName) === false);
  if (missing.length === KINDS.length) {
    return 'all';
  }
  if (missing.length > 0) {
    return 'partial';
  }
  return 'none';
}

describe('API resource discovery parsing', () => {
  it('reads resource plurals and ignores subresources', () => {
    expect(
      resourceNamesFromDiscovery(
        apiResourceList(WAF_GROUP, WAF_RESOURCES, ['wafpolicies/status', 'includes/status'])
      )
    ).toEqual(WAF_RESOURCES);
  });

  it('rejects a body that is not an APIResourceList', () => {
    expect(resourceNamesFromDiscovery(undefined)).toBeUndefined();
    expect(resourceNamesFromDiscovery({ kind: 'Status', code: 403 })).toBeUndefined();
  });
});

describe('kubeWAF CRD discovery', () => {
  it('marks every CRD installed when both groups list all eight resources', async () => {
    const state = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () =>
          apiResourceList(WAF_GROUP, WAF_RESOURCES, [
            'wafpolicies/status',
            'crowdseccollections/status',
          ]),
        [SECLANG_PATH]: () =>
          apiResourceList(SECLANG_GROUP, SECLANG_RESOURCES, ['secrules/status']),
      })
    );

    expect(state.loading).toBe(false);
    expect(state.names).toEqual(new Set(KINDS.map(kind => kind.crdName)));
    expect(installedMap(state)).toEqual(
      Object.fromEntries(KINDS.map(kind => [kind.crdName, true]))
    );
    expect(missingBanner(state)).toBe('none');
  });

  it('marks a group missing when discovery returns 404', async () => {
    const state = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () => apiResourceList(WAF_GROUP, WAF_RESOURCES),
        [SECLANG_PATH]: () => {
          throw httpError(404, 'Not Found');
        },
      })
    );

    expect(crdInstalled(state, 'wafpolicies.waf.kubewaf.io')).toBe(true);
    expect(crdInstalled(state, 'secrules.seclang.kubewaf.io')).toBe(false);
    expect(crdInstalled(state, 'secactions.seclang.kubewaf.io')).toBe(false);
    expect(missingBanner(state)).toBe('partial');
  });

  it('marks a specific resource missing when it is absent from discovery', async () => {
    const state = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () =>
          apiResourceList(
            WAF_GROUP,
            WAF_RESOURCES.filter(name => name !== 'crowdseccollections')
          ),
        [SECLANG_PATH]: () => apiResourceList(SECLANG_GROUP, SECLANG_RESOURCES),
      })
    );

    expect(crdInstalled(state, 'crowdseccollections.waf.kubewaf.io')).toBe(false);
    expect(crdInstalled(state, 'wafpolicies.waf.kubewaf.io')).toBe(true);
    expect(missingBanner(state)).toBe('partial');
  });

  it('reports every CRD missing when neither group is installed', async () => {
    const state = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () => {
          throw httpError(404, 'Not Found');
        },
        [SECLANG_PATH]: () => {
          throw httpError(404, 'Not Found');
        },
      })
    );

    expect(state.names).toEqual(new Set());
    expect(installedMap(state)).toEqual(
      Object.fromEntries(KINDS.map(kind => [kind.crdName, false]))
    );
    expect(missingBanner(state)).toBe('all');
  });

  it('leaves installation unknown on 403 instead of reporting CRDs missing', async () => {
    const state = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () => {
          throw httpError(403, 'Forbidden');
        },
        [SECLANG_PATH]: () => {
          throw httpError(403, 'Forbidden');
        },
      })
    );

    expect(state.names).toBeUndefined();
    expect(installedMap(state)).toEqual(
      Object.fromEntries(KINDS.map(kind => [kind.crdName, undefined]))
    );
    expect(missingBanner(state)).toBe('none');
  });

  it('leaves installation unknown on 500 and network errors', async () => {
    const serverError = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () => {
          throw httpError(500, 'Internal Server Error');
        },
        [SECLANG_PATH]: () => {
          throw httpError(500, 'Internal Server Error');
        },
      })
    );
    expect(serverError.names).toBeUndefined();
    expect(missingBanner(serverError)).toBe('none');
    expect(crdInstalled(serverError, 'wafpolicies.waf.kubewaf.io')).toBeUndefined();

    const networkError = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () => {
          throw new Error('Network error: unreachable');
        },
        [SECLANG_PATH]: () => {
          throw new Error('Network error: unreachable');
        },
      })
    );
    expect(networkError.names).toBeUndefined();
    expect(missingBanner(networkError)).toBe('none');
  });

  it('does not treat a 403 group as missing when the other group is installed', async () => {
    const state = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () => apiResourceList(WAF_GROUP, WAF_RESOURCES),
        [SECLANG_PATH]: () => {
          throw httpError(403, 'Forbidden');
        },
      })
    );

    expect(crdInstalled(state, 'wafpolicies.waf.kubewaf.io')).toBe(true);
    expect(crdInstalled(state, 'secrules.seclang.kubewaf.io')).toBeUndefined();
    expect(crdInstalled(state, 'secactions.seclang.kubewaf.io')).toBeUndefined();
    expect(missingBanner(state)).toBe('none');
  });

  it('leaves a malformed discovery body unknown', async () => {
    const state = await loadCrdState(
      requestFrom({
        [WAF_PATH]: () => ({ kind: 'Status', status: 'Failure', code: 200 }),
        [SECLANG_PATH]: () => apiResourceList(SECLANG_GROUP, SECLANG_RESOURCES),
      })
    );

    expect(crdInstalled(state, 'wafpolicies.waf.kubewaf.io')).toBeUndefined();
    expect(crdInstalled(state, 'secrules.seclang.kubewaf.io')).toBe(true);
    expect(missingBanner(state)).toBe('none');
  });

  it('returns undefined from crdInstalled while discovery is still loading', () => {
    expect(crdInstalled({ loading: true }, 'wafpolicies.waf.kubewaf.io')).toBeUndefined();
    expect(missingBanner({ loading: true })).toBe('none');
  });
});
