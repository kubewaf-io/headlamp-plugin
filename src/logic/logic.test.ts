/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import {
  DEFAULT_NAMESPACE_PAGE_SIZE,
  NAMESPACE_PAGE_SIZES,
  NamespaceInfo,
  namespaceMayUse,
  namespacePage,
  namespacesThatMayUse,
  referenceableNamespaces,
} from './access';
import {
  decodeMatches,
  isKubeWafLogLine,
  isWafAuditLine,
  joinParts,
  logRows,
  parseLogText,
  parseSummary,
  queryUnescape,
} from './blocklog';
import { conditionTone, failingConditions, findCondition } from './conditions';
import { PodIdentity, podRole, rankPods } from './dataplane';
import {
  buildExclusion,
  draftErrors,
  exclusionYaml,
  isProtectedRule,
  suggestExclusionName,
} from './exclusion';
import { indexObjects, KubeBody } from './objects';
import { resolvePolicy } from './resolve';
import { selectorMatches } from './selector';

describe('label selectors', () => {
  it('matches empty selectors and matchLabels', () => {
    expect(selectorMatches(undefined, { team: 'store' })).toBe(true);
    expect(selectorMatches({ matchLabels: { team: 'store' } }, { team: 'store' })).toBe(true);
    expect(selectorMatches({ matchLabels: { team: 'store' } }, { team: 'other' })).toBe(false);
  });

  it('follows In, NotIn, Exists, and DoesNotExist', () => {
    const labels = { team: 'store' };
    expect(
      selectorMatches(
        { matchExpressions: [{ key: 'team', operator: 'In', values: ['store'] }] },
        labels
      )
    ).toBe(true);
    expect(
      selectorMatches(
        { matchExpressions: [{ key: 'missing', operator: 'NotIn', values: ['a'] }] },
        labels
      )
    ).toBe(true);
    expect(
      selectorMatches({ matchExpressions: [{ key: 'team', operator: 'Exists' }] }, labels)
    ).toBe(true);
    expect(
      selectorMatches({ matchExpressions: [{ key: 'team', operator: 'DoesNotExist' }] }, labels)
    ).toBe(false);
  });
});

describe('allowedNamespaces', () => {
  const namespaces = [
    { name: 'shop', labels: { team: 'store' } },
    { name: 'other', labels: { team: 'billing' } },
  ];

  it('always allows the owner namespace', () => {
    expect(namespaceMayUse({ from: 'Same' }, 'shop', namespaces[0])).toBe(true);
    expect(namespaceMayUse({ from: 'Same' }, 'shop', namespaces[1])).toBe(false);
    expect(namespaceMayUse({ from: 'All' }, 'shop', namespaces[1])).toBe(true);
  });

  it('selects namespaces by label and keeps the owner', () => {
    const allowed = namespacesThatMayUse(
      { from: 'Selector', selector: { matchLabels: { team: 'store' } } },
      'shop',
      namespaces
    );
    expect(allowed.map(namespace => namespace.name)).toEqual(['shop']);
  });

  it('lists only the owner when from is Same', () => {
    expect(
      referenceableNamespaces({ from: 'Same' }, 'shop', namespaces).map(namespace => namespace.name)
    ).toEqual(['shop']);
  });

  it('lists selector matches and the owner when the owner labels do not match', () => {
    expect(
      referenceableNamespaces(
        { from: 'Selector', selector: { matchLabels: { team: 'billing' } } },
        'shop',
        namespaces
      ).map(namespace => namespace.name)
    ).toEqual(['other', 'shop']);
  });

  it('lists every namespace when from is All', () => {
    expect(
      referenceableNamespaces({ from: 'All' }, 'shop', [
        { name: 'zeta' },
        { name: 'shop' },
        { name: 'alpha' },
      ]).map(namespace => namespace.name)
    ).toEqual(['alpha', 'shop', 'zeta']);
  });

  it('includes the owner when the namespace list omitted it', () => {
    expect(
      namespacesThatMayUse({ from: 'Same' }, 'shop', [{ name: 'other' }]).map(
        namespace => namespace.name
      )
    ).toEqual(['shop']);
  });

  it('pages referenceable namespaces at 10, 25, and 50 rows', () => {
    const names = Array.from({ length: 30 }, (_, index) => `ns-${String(index).padStart(2, '0')}`);
    expect(DEFAULT_NAMESPACE_PAGE_SIZE).toBe(10);
    expect([...NAMESPACE_PAGE_SIZES]).toEqual([10, 25, 50]);
    expect(namespacePage(names, 0, DEFAULT_NAMESPACE_PAGE_SIZE)).toEqual(names.slice(0, 10));
    expect(namespacePage(names, 2, 10)).toEqual(names.slice(20, 30));
    expect(namespacePage(names, 0, 25)).toEqual(names.slice(0, 25));
    expect(namespacePage(names, 0, 50)).toEqual(names);
    expect(namespacePage(names, -1, 10)).toEqual(names.slice(0, 10));
  });
});

describe('policy resolution', () => {
  const bodies: KubeBody[] = [
    {
      kind: 'RuleSet',
      metadata: { name: 'checkout', namespace: 'shop' },
      spec: {
        allowedNamespaces: { from: 'Selector', selector: { matchLabels: { team: 'store' } } },
        ruleRefs: [
          { group: 'waf.kubewaf.io', kind: 'CRS', name: 'baseline' },
          { group: 'waf.kubewaf.io', kind: 'Include', name: 'owasp' },
          { group: 'waf.kubewaf.io', kind: 'Exclusion', name: 'range-header' },
        ],
      },
    },
    {
      kind: 'CRS',
      metadata: { name: 'baseline', namespace: 'shop' },
      spec: { paranoia: 2, detectionParanoia: 2, inboundAnomalyThreshold: 5 },
    },
    {
      kind: 'Include',
      metadata: { name: 'owasp', namespace: 'shop' },
      spec: { virtualPath: '@owasp_crs/*.conf' },
      status: { conditions: [{ type: 'Ready', status: 'True', reason: 'Compiled' }] },
    },
    {
      kind: 'Exclusion',
      metadata: { name: 'range-header', namespace: 'shop' },
      spec: { rules: { ids: [921230] } },
      status: { conditions: [{ type: 'Ready', status: 'True', reason: 'Compiled' }] },
    },
    {
      kind: 'RuleSet',
      metadata: { name: 'private', namespace: 'platform' },
      spec: {
        allowedNamespaces: { from: 'Same' },
        ruleRefs: [{ group: 'waf.kubewaf.io', kind: 'CRS', name: 'baseline' }],
      },
    },
  ];
  const index = indexObjects(bodies);
  const namespaces: NamespaceInfo[] = [
    { name: 'shop', labels: { team: 'store' } },
    { name: 'other', labels: {} },
  ];

  it('expands a permitted rule set into CRS, includes, and exclusions', () => {
    const resolved = resolvePolicy(
      {
        kind: 'WAFPolicy',
        metadata: { name: 'storefront', namespace: 'shop' },
        spec: {
          ruleSetRefs: [{ group: 'waf.kubewaf.io', kind: 'RuleSet', name: 'checkout' }],
        },
      },
      index,
      namespaces
    );
    expect(resolved.issues).toEqual([]);
    expect(resolved.ruleSets.map(node => node.name)).toEqual(['checkout']);
    expect(resolved.objects.map(node => `${node.kind}/${node.name}`)).toEqual([
      'CRS/baseline',
      'Include/owasp',
      'Exclusion/range-header',
    ]);
    expect(resolved.objects[0].detail).toContain('paranoia 2');
  });

  it('records a missing rule set and a reference the selector does not permit', () => {
    const missing = resolvePolicy(
      {
        kind: 'WAFPolicy',
        metadata: { name: 'missing-rules', namespace: 'shop' },
        spec: {
          ruleSetRefs: [{ group: 'waf.kubewaf.io', kind: 'RuleSet', name: 'not-there' }],
        },
      },
      index,
      namespaces
    );
    expect(missing.ruleSets[0].statusText).toBe('NotFound');

    const denied = resolvePolicy(
      {
        kind: 'WAFPolicy',
        metadata: { name: 'borrowed', namespace: 'other' },
        spec: {
          ruleSetRefs: [
            { group: 'waf.kubewaf.io', kind: 'RuleSet', name: 'checkout', namespace: 'shop' },
          ],
        },
      },
      index,
      namespaces
    );
    expect(denied.ruleSets[0].statusText).toBe('RefNotPermitted');
    expect(denied.objects).toEqual([]);
  });
});

describe('block log', () => {
  const matches = '%2e921230%2fwarning%3aREQUEST%5fHEADERS%3arange%7e';

  it('decodes the url-encoded match list and drops TX targets', () => {
    expect(queryUnescape(matches)).toBe('.921230/warning:REQUEST_HEADERS:range~');
    expect(decodeMatches(matches)).toEqual([
      { id: '921230', severity: 'warning', variable: 'REQUEST_HEADERS:range' },
    ]);
    const encoded = encodeURIComponent(
      '.980100/notice:TX:score~921230/warning:REQUEST_HEADERS:range~'
    );
    expect(decodeMatches(encoded)).toEqual([
      { id: '921230', severity: 'warning', variable: 'REQUEST_HEADERS:range' },
    ]);
  });

  it('parses a v2 line and joins part objects', () => {
    const line = JSON.stringify({
      schema: 'v2',
      event: 'kubewaf.block',
      action: 'deny',
      policy: 'shop/storefront',
      policy_kind: 'WAFPolicy',
      route: 'shop/HTTPRoute/checkout',
      host: 'shop.example.com',
      method: 'GET',
      path: '/catalog/item',
      client_ip: '203.0.113.10',
      score: '5',
      threshold: '5',
      paranoia: '2',
      request_id: 'req-range-1',
      matches,
      matches_truncated: '0',
    });
    const parsed = parseLogText(`2026-12-10T12:00:00.000000000Z ${line}`);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].timestamp).toBe('2026-12-10T12:00:00.000000000Z');
    expect(parsed[0].summary.rules[0].id).toBe('921230');
    const rows = logRows(parsed);
    const envoy = `[2026-12-10T12:00:01.000Z][1][info][wasm] wasm log ${JSON.stringify({
      schema: 'v2',
      event: 'kubewaf.detect',
      action: 'detect',
      policy: 'shop/storefront',
      method: 'GET',
      path: '/health',
      host: 'shop.example',
      client_ip: '203.0.113.8',
      request_id: 'req-envoy-1',
      matches,
    })}`;
    const fromEnvoy = parseLogText(`2026-12-10T12:00:01.000000000Z ${envoy}`);
    expect(fromEnvoy[0].summary.event).toBe('kubewaf.detect');
    expect(fromEnvoy[0].summary.rules[0].id).toBe('921230');
    const partA = `[2026-12-10T12:00:02.000Z][1][info][wasm] ${JSON.stringify({
      schema: 'v2',
      part: 1,
      event: 'kubewaf.block',
      action: 'deny',
      policy: 'shop/',
      path: '/hea',
      request_id: 'req-part',
    })}`;
    const partB = `[2026-12-10T12:00:02.100Z][1][info][wasm] ${JSON.stringify({
      schema: 'v2',
      part: 2,
      policy: 'storefront',
      path: 'lth',
    })}`;
    const prefixed = parseLogText(`${partA}\n${partB}`);
    expect(prefixed).toHaveLength(1);
    expect(prefixed[0].summary.policy).toBe('shop/storefront');
    expect(prefixed[0].summary.path).toBe('/health');
    expect(rows[0]).toMatchObject({
      ruleId: '921230',
      message: 'HTTP Range Header detected',
      method: 'GET',
      uri: '/catalog/item',
      variable: 'REQUEST_HEADERS:range',
      policy: 'shop/storefront',
    });

    const joined = joinParts([
      {
        schema: 'v2',
        part: 980100,
        event: 'kubewaf.detect',
        action: 'detect',
        policy_kind: 'WAFPolicy',
      },
      { schema: 'v2', part: 980121, policy: 'shop/storefront' },
      { schema: 'v2', part: 980130, method: 'GET', path: '/catalog/item' },
      { schema: 'v2', part: 980140, matches },
    ]);
    expect(joined.event).toBe('kubewaf.detect');
    expect(joined.policy).toBe('shop/storefront');
    expect(joined.method).toBe('GET');
    expect(joined.rules[0].id).toBe('921230');
  });

  it('keeps a v1 rules array and treats a missing schema as v1', () => {
    const summary = parseSummary({
      event: 'kubewaf.block',
      action: 'deny',
      policy: 'shop/storefront',
      rules: [{ id: '921230', msg: 'range header', variable: 'REQUEST_HEADERS:range' }],
    });
    expect(summary.schema).toBe('v1');
    expect(summary.rules[0].msg).toBe('range header');
  });

  it('skips waf-audit records and still joins block parts around them', () => {
    const block = JSON.stringify({
      schema: 'v2',
      event: 'kubewaf.block',
      action: 'deny',
      policy: 'shop/storefront',
      method: 'GET',
      path: '/catalog/item',
      request_id: 'req-audit-1',
      matches,
    });
    const audit =
      'waf-audit {"transaction_id":"req-audit-1","unix_timestamp":1765400000,"rule_ids":[921230],"cut":"size","bytes":16000}';
    const nestedAudit =
      '2026-12-10T12:00:03.000000000Z [info][dynamic_modules] waf-audit {"transaction":{"id":"req-audit-2","request":{"uri":"/catalog/item"}},"messages":[{"data":{"id":921230}}]}';
    const partA = JSON.stringify({
      schema: 'v2',
      part: 1,
      event: 'kubewaf.block',
      action: 'deny',
      policy: 'shop/',
      path: '/hea',
      request_id: 'req-part-audit',
    });
    const partB = JSON.stringify({
      schema: 'v2',
      part: 2,
      policy: 'storefront',
      path: 'lth',
    });
    expect(isWafAuditLine(audit)).toBe(true);
    expect(isWafAuditLine(nestedAudit)).toBe(true);
    expect(isWafAuditLine(block)).toBe(false);
    expect(isKubeWafLogLine(audit)).toBe(true);
    expect(isKubeWafLogLine('envoy access log')).toBe(false);
    expect(isKubeWafLogLine(`prefix ${block}`)).toBe(true);

    const mixed = parseLogText(
      [
        `2026-12-10T12:00:00.000000000Z ${block}`,
        `2026-12-10T12:00:01.000000000Z ${audit}`,
        nestedAudit,
        `2026-12-10T12:00:04.000000000Z ${partA}`,
        `2026-12-10T12:00:04.100000000Z ${audit}`,
        `2026-12-10T12:00:04.200000000Z ${partB}`,
      ].join('\n')
    );
    expect(mixed).toHaveLength(2);
    expect(mixed[0].summary.event).toBe('kubewaf.block');
    expect(mixed[0].summary.requestId).toBe('req-audit-1');
    expect(mixed[0].summary.rules[0].id).toBe('921230');
    expect(mixed[1].summary.policy).toBe('shop/storefront');
    expect(mixed[1].summary.path).toBe('/health');
    expect(parseLogText(audit)).toEqual([]);
  });
});

describe('exclusion draft', () => {
  const base = {
    name: 'rule-921230',
    namespace: 'shop',
    reason: 'Video clients send Range',
    ruleId: 921230,
    variable: 'REQUEST_HEADERS:range',
    path: '/catalog/item',
    pathType: 'exact' as const,
    method: 'GET',
    limitMethod: true,
  };

  it('builds a whole-rule, variable, and path exclusion', () => {
    expect(buildExclusion({ ...base, scope: 'rule' }).spec.targets).toBeUndefined();
    expect(buildExclusion({ ...base, scope: 'variable' }).spec.targets).toEqual([
      'REQUEST_HEADERS:range',
    ]);
    const path = buildExclusion({ ...base, scope: 'path' });
    expect(path.spec.match).toEqual({
      paths: [{ exact: '/catalog/item' }],
      methods: ['GET'],
    });
    expect(exclusionYaml(path)).toContain('kind: Exclusion');
    expect(exclusionYaml(path)).toContain('exact: /catalog/item');
  });

  it('rejects protected rules, bare collections, and bad names', () => {
    expect(isProtectedRule(949110)).toBe(true);
    expect(isProtectedRule(980100)).toBe(true);
    expect(isProtectedRule(921230)).toBe(false);
    expect(draftErrors({ ...base, scope: 'rule', ruleId: 949110 })).toEqual([
      expect.stringContaining('protected'),
    ]);
    expect(draftErrors({ ...base, scope: 'variable', variable: 'ARGS' })[0]).toContain(
      'collection:key'
    );
    expect(suggestExclusionName('921230', 'path')).toBe('path-921230');
    expect(draftErrors({ ...base, scope: 'rule', name: 'Not_Valid' })).toEqual([
      expect.stringContaining('DNS label'),
    ]);
  });
});

describe('conditions and pods', () => {
  it('treats readiness False and Expired True as failing', () => {
    const conditions = [
      {
        type: 'RulesResolved',
        status: 'False',
        reason: 'NotFound',
        message: 'RuleSet shop/missing not found',
      },
      { type: 'Ready', status: 'True', reason: 'Ready' },
      { type: 'Expired', status: 'True', reason: 'Expired' },
    ];
    expect(failingConditions(conditions).map(condition => condition.type)).toEqual([
      'RulesResolved',
      'Expired',
    ]);
    expect(conditionTone(findCondition(conditions, 'RulesResolved'))).toBe('error');
    expect(conditionTone(undefined)).toBe('warning');
  });

  it('prefers the policy proxy and still lists other envoy pods', () => {
    const hints = {
      gateways: ['edge'],
      gatewayNamespace: 'shop',
      proxyNamespace: 'envoy-gateway-system',
    };
    const pods: PodIdentity[] = [
      { name: 'operator', namespace: 'kubewaf', labels: { 'app.kubernetes.io/name': 'kubewaf' } },
      {
        name: 'envoy-shop',
        namespace: 'shop',
        labels: {
          'app.kubernetes.io/name': 'envoy',
          'gateway.envoyproxy.io/owning-gateway-name': 'edge',
          'gateway.envoyproxy.io/owning-gateway-namespace': 'shop',
        },
      },
      {
        name: 'envoy-other',
        namespace: 'other',
        labels: { 'app.kubernetes.io/component': 'proxy' },
      },
      { name: 'api', namespace: 'shop', labels: { app: 'api' } },
    ];
    expect(podRole(pods[3], hints)).toBeUndefined();
    expect(rankPods(pods, hints).map(pod => pod.name)).toEqual([
      'envoy-shop',
      'envoy-other',
      'operator',
    ]);
  });
});
