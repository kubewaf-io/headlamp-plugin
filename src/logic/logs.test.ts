/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { discoverScope, envoyContainer, selectProxyPods } from './dataplane';
import { dedupeLines, formatLogError, newestLogTime, podLogQuery } from './logfetch';

describe('proxy discovery', () => {
  it('follows an HTTPRoute parent Gateway and a merged GatewayClass', () => {
    const scope = discoverScope(
      'shop',
      [{ kind: 'HTTPRoute', name: 'checkout' }],
      [
        {
          name: 'checkout',
          namespace: 'shop',
          parentRefs: [{ kind: 'Gateway', name: 'edge' }],
        },
      ],
      [{ name: 'edge', namespace: 'shop', gatewayClassName: 'eg' }]
    );
    expect(scope.routes).toEqual([{ namespace: 'shop', name: 'checkout' }]);
    expect(scope.gateways).toEqual([{ namespace: 'shop', name: 'edge' }]);
    expect(scope.gatewayClasses).toEqual(['eg']);
    const pods = selectProxyPods(
      [
        {
          name: 'edge-a',
          namespace: 'envoy-gateway-system',
          labels: {
            'app.kubernetes.io/name': 'envoy',
            'gateway.envoyproxy.io/owning-gateway-name': 'edge',
            'gateway.envoyproxy.io/owning-gateway-namespace': 'shop',
          },
        },
        {
          name: 'edge-b',
          namespace: 'shop',
          labels: {
            'app.kubernetes.io/name': 'envoy',
            'gateway.envoyproxy.io/owning-gateway-name': 'edge',
            'gateway.envoyproxy.io/owning-gateway-namespace': 'shop',
          },
        },
        {
          name: 'merged',
          namespace: 'envoy-gateway-system',
          labels: {
            'app.kubernetes.io/component': 'proxy',
            'gateway.envoyproxy.io/owning-gatewayclass': 'eg',
          },
        },
        {
          name: 'other',
          namespace: 'other',
          labels: { 'app.kubernetes.io/name': 'envoy' },
        },
      ],
      scope
    );
    expect(pods.pods.map(pod => pod.name)).toEqual(['edge-a', 'merged', 'edge-b']);
    expect(envoyContainer(['istio-proxy', 'envoy'])).toBe('envoy');
  });

  it('explains a missing HTTPRoute and falls back to the status proxy namespace', () => {
    const scope = discoverScope('shop', [{ kind: 'HTTPRoute', name: 'missing' }], [], []);
    expect(scope.notes.join(' ')).toContain('HTTPRoute shop/missing was not found');
    const pods = selectProxyPods(
      [
        {
          name: 'proxy-1',
          namespace: 'buttah-system',
          labels: { 'app.kubernetes.io/name': 'envoy' },
        },
      ],
      scope,
      'buttah-system'
    );
    expect(pods.pods.map(pod => pod.name)).toEqual(['proxy-1']);
    expect(pods.notes.join(' ')).toContain('buttah-system');
  });

  it('falls back to Gateway-labeled envoy pods when the HTTPRoute is missing', () => {
    const scope = discoverScope('shop', [{ kind: 'HTTPRoute', name: 'api' }], [], []);
    const pods = selectProxyPods(
      [
        {
          name: 'edge-a',
          namespace: 'shop',
          labels: {
            'app.kubernetes.io/name': 'envoy',
            'gateway.envoyproxy.io/owning-gateway-name': 'edge',
            'gateway.envoyproxy.io/owning-gateway-namespace': 'shop',
          },
        },
        {
          name: 'other',
          namespace: 'other',
          labels: {
            'app.kubernetes.io/name': 'envoy',
            'gateway.envoyproxy.io/owning-gateway-name': 'elsewhere',
            'gateway.envoyproxy.io/owning-gateway-namespace': 'other',
          },
        },
      ],
      scope,
      'proxy-system',
      'edge-proxy',
      { policyNamespace: 'shop', gatewayName: 'edge' }
    );
    expect(pods.pods.map(pod => pod.name)).toEqual(['edge-a']);
    expect(envoyContainer(['shutdown-manager', 'envoy'])).toBe('envoy');
  });
});

describe('log polling', () => {
  it('drops lines already seen and keeps the newest timestamp', () => {
    const first = dedupeLines(
      new Set(),
      '2026-12-14T12:00:00.000000000Z one\n2026-12-14T12:00:01.000000000Z two'
    );
    const second = dedupeLines(
      first.seen,
      '2026-12-14T12:00:01.000000000Z two\n2026-12-14T12:00:02.000000000Z three'
    );
    expect(second.fresh).toEqual(['2026-12-14T12:00:02.000000000Z three']);
    expect(newestLogTime(second.fresh)).toBe('2026-12-14T12:00:02.000000000Z');
    expect(
      podLogQuery({ container: 'envoy', sinceTime: '2026-12-14T12:00:02.000000000Z' })
    ).toEqual({
      container: 'envoy',
      timestamps: 'true',
      sinceTime: '2026-12-14T12:00:02.000000000Z',
    });
  });

  it('includes the HTTP status on a forbidden log read', () => {
    const error = new Error('Forbidden');
    (error as { status?: number }).status = 403;
    expect(formatLogError('shop/proxy', error)).toContain('HTTP 403');
    expect(formatLogError('shop/proxy', error)).toContain('pods/log');
  });
});
