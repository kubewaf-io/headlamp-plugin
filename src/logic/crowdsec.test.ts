/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { NamespaceInfo } from './access';
import {
  crowdSecRuleCount,
  mergeCrowdSecRefs,
  resolveCrowdSecRefs,
  ruleSetsReferencing,
  statusCrowdSecProblems,
} from './crowdsec';
import { indexObjects, KubeBody } from './objects';
import { resolvePolicy } from './resolve';

const collection = {
  name: 'crowdsecurity/vpatch-CVE-2017-9841',
  author: 'crowdsecurity',
  'appsec-rules': [
    {
      name: 'crowdsecurity/vpatch-CVE-2017-9841',
      rules: [
        {
          and: [
            {
              zones: ['URI'],
              match: { type: 'endsWith', value: '/util/php/eval-stdin.php' },
            },
          ],
        },
      ],
      seclang_rules: ['SecRule REQUEST_URI "@endsWith /x" "id:100200,phase:1,deny"', '  '],
    },
  ],
};

describe('crowdsec rule count', () => {
  it('counts top-level rules and seclang lines, not nested and/or children', () => {
    expect(crowdSecRuleCount({})).toBe(0);
    expect(crowdSecRuleCount(collection)).toBe(2);
    expect(
      crowdSecRuleCount({
        seclang_rules: ['SecRule ARGS "@rx a" "id:100201,phase:2,deny"'],
        'appsec-rules': [{ rules: [{ zones: ['ARGS'] }, { zones: ['URI'] }] }],
      })
    ).toBe(3);
  });
});

describe('crowdsec reference resolution', () => {
  const bodies: KubeBody[] = [
    {
      kind: 'CrowdSecCollection',
      metadata: { name: 'vpatch', namespace: 'shop', labels: { app: 'vpatch' } },
      spec: {
        ...collection,
        allowedNamespaces: { from: 'Same' },
      },
      status: { conditions: [{ type: 'Ready', status: 'True', reason: 'Compiled' }] },
    },
    {
      kind: 'CrowdSecCollection',
      metadata: { name: 'shared', namespace: 'platform', labels: { app: 'shared' } },
      spec: {
        name: 'crowdsecurity/shared',
        allowedNamespaces: { from: 'All' },
        'appsec-rules': [{ rules: [{ zones: ['URI'] }] }],
      },
      status: { conditions: [{ type: 'Ready', status: 'True', reason: 'Compiled' }] },
    },
    {
      kind: 'CrowdSecCollection',
      metadata: { name: 'private-rules', namespace: 'platform' },
      spec: {
        name: 'crowdsecurity/private',
        allowedNamespaces: { from: 'Same' },
        'appsec-rules': [{ rules: [{ zones: ['URI'] }] }],
      },
      status: { conditions: [{ type: 'Ready', status: 'True', reason: 'Compiled' }] },
    },
    {
      kind: 'CrowdSecCollection',
      metadata: { name: 'broken', namespace: 'shop' },
      spec: {
        name: 'crowdsecurity/broken',
        allowedNamespaces: { from: 'Selector', selector: { matchLabels: { team: 'store' } } },
      },
      status: {
        conditions: [{ type: 'Ready', status: 'False', reason: 'Invalid', message: 'no SecLang' }],
      },
    },
    {
      kind: 'RuleSet',
      metadata: { name: 'checkout', namespace: 'shop' },
      spec: {
        ruleRefs: [
          { group: 'waf.kubewaf.io', kind: 'CrowdSecCollection', name: 'vpatch' },
          { group: 'waf.kubewaf.io', kind: 'CRS', name: 'baseline' },
        ],
      },
    },
    {
      kind: 'RuleSet',
      metadata: { name: 'picked', namespace: 'shop' },
      spec: {
        ruleRefs: [
          {
            group: 'waf.kubewaf.io',
            kind: 'CrowdSecCollection',
            selector: { matchLabels: { app: 'vpatch' } },
          },
        ],
      },
    },
    {
      kind: 'RuleSet',
      metadata: { name: 'elsewhere', namespace: 'other' },
      spec: {
        ruleRefs: [
          {
            group: 'waf.kubewaf.io',
            kind: 'CrowdSecCollection',
            name: 'vpatch',
            namespace: 'shop',
          },
        ],
      },
    },
  ];
  const index = indexObjects(bodies);
  const namespaces: NamespaceInfo[] = [
    { name: 'shop', labels: { team: 'store' } },
    { name: 'other', labels: {} },
    { name: 'platform', labels: {} },
  ];

  it('resolves a same-namespace collection and reports missing, denied, and not ready refs', () => {
    const rows = resolveCrowdSecRefs(
      'shop',
      [
        { group: 'waf.kubewaf.io', kind: 'CrowdSecCollection', name: 'vpatch' },
        { group: 'waf.kubewaf.io', kind: 'CrowdSecCollection', name: 'not-there' },
        {
          group: 'waf.kubewaf.io',
          kind: 'CrowdSecCollection',
          name: 'private-rules',
          namespace: 'platform',
        },
        {
          group: 'waf.kubewaf.io',
          kind: 'CrowdSecCollection',
          name: 'shared',
          namespace: 'platform',
        },
        { group: 'waf.kubewaf.io', kind: 'CrowdSecCollection', name: 'broken' },
        { group: 'waf.kubewaf.io', kind: 'CRS', name: 'baseline' },
        {
          group: 'waf.kubewaf.io',
          kind: 'CrowdSecCollection',
          selector: { matchLabels: { app: 'missing' } },
        },
      ],
      index,
      namespaces
    );
    expect(rows.map(row => `${row.name}:${row.statusText}`)).toEqual([
      'vpatch:Ready',
      'not-there:NotFound',
      'private-rules:RefNotPermitted',
      'shared:Ready',
      'broken:NotReady',
      '(no match):SelectorEmpty',
    ]);
    expect(rows[0].detail).toContain('2 rules');
    expect(rows[4].detail).toContain('no SecLang');
  });

  it('lists RuleSets that name or select the collection', () => {
    expect(ruleSetsReferencing('shop', 'vpatch', { app: 'vpatch' }, index)).toEqual([
      { namespace: 'other', name: 'elsewhere', via: 'name' },
      { namespace: 'shop', name: 'checkout', via: 'name' },
      { namespace: 'shop', name: 'picked', via: 'selector' },
    ]);
    expect(
      ruleSetsReferencing('shop', 'vpatch', { app: 'other' }, index).map(row => row.name)
    ).toEqual(['elsewhere', 'checkout']);
  });

  it('keeps a status-only problem and ignores a duplicate of a live ref', () => {
    const computed = resolveCrowdSecRefs(
      'shop',
      [{ group: 'waf.kubewaf.io', kind: 'CrowdSecCollection', name: 'vpatch' }],
      index,
      namespaces
    );
    const reported = statusCrowdSecProblems({
      missingRefs: [{ kind: 'CrowdSecCollection', namespace: 'shop', name: 'gone' }],
      notPermittedRefs: [
        {
          kind: 'CrowdSecCollection',
          namespace: 'shop',
          name: 'vpatch',
          reason: 'RefNotPermitted',
        },
        { kind: 'CRS', namespace: 'shop', name: 'baseline' },
      ],
      unresolvedRefs: 'not-a-list',
    });
    expect(reported.map(row => row.name)).toEqual(['gone', 'vpatch']);
    expect(mergeCrowdSecRefs(computed, reported).map(row => row.name)).toEqual(['vpatch', 'gone']);
  });

  it('walks a policy rule set into a collection, including custom rules', () => {
    const resolved = resolvePolicy(
      {
        kind: 'WAFPolicy',
        metadata: { name: 'storefront', namespace: 'shop' },
        spec: {
          customRules: [{ kind: 'CrowdSecCollection', name: 'broken' }],
          ruleSetRefs: [{ group: 'waf.kubewaf.io', kind: 'RuleSet', name: 'checkout' }],
        },
      },
      index,
      namespaces
    );
    expect(resolved.objects.map(node => `${node.kind}/${node.name}:${node.statusText}`)).toEqual([
      'CrowdSecCollection/broken:NotReady',
      'CrowdSecCollection/vpatch:Ready',
      'CRS/baseline:NotFound',
    ]);
    expect(resolved.objects[1].detail).toContain('crowdsecurity/vpatch-CVE-2017-9841');
  });
});
