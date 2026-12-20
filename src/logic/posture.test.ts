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
  diagramScores,
  formatPoints,
  gradeFor,
  parseFindings,
  parsePosture,
  scoreMarkKeys,
  scoringRules,
} from './posture';

const findings = [
  { points: 30, reason: 'paranoia 2' },
  { points: 15, reason: 'Blocking' },
  { points: 4, reason: 'RequestOnly inspection' },
  { points: 8, reason: 'request body access' },
  {
    points: -2,
    reason: 'exclusion shop/var-921230 removes 921230 (PL3 critical): 4 x target 0.4 = 2',
    ruleId: 921230,
  },
  { points: 0, reason: 'CRSOverridden platform/strict by shop/baseline' },
];

describe('posture score', () => {
  it('reads the published value and grade, and leaves a missing score unset', () => {
    expect(gradeFor(100)).toBe('A');
    expect(gradeFor(90)).toBe('A');
    expect(gradeFor(75)).toBe('B');
    expect(gradeFor(60)).toBe('C');
    expect(gradeFor(40)).toBe('D');
    expect(gradeFor(39)).toBe('F');
    expect(
      parsePosture({ score: { value: 55, grade: 'D', observedGeneration: 2 }, findings })?.grade
    ).toBe('D');
    expect(parsePosture({ findings })).toBeUndefined();
    expect(parsePosture({})).toBeUndefined();
  });

  it('compares each scoring rule with its maximum and counts points lost', () => {
    const rules = scoringRules(findings, [{ kind: 'CRS', namespace: 'shop', name: 'baseline' }], {
      kind: 'WAFPolicy',
      namespace: 'shop',
      name: 'storefront',
    });
    const paranoia = rules.find(rule => rule.id === 'paranoia');
    const response = rules.find(rule => rule.id === 'response-body');
    const removal = rules.find(rule => rule.ruleId === 921230);
    expect(paranoia).toMatchObject({ possible: 45, earned: 30, lost: 15, passed: false });
    expect(paranoia?.resource).toEqual({ kind: 'CRS', namespace: 'shop', name: 'baseline' });
    expect(response).toMatchObject({ possible: 7, earned: 0, lost: 7, passed: false });
    expect(removal).toMatchObject({
      lost: 2,
      passed: false,
      resource: { kind: 'Exclusion', namespace: 'shop', name: 'var-921230' },
    });
    expect(removal?.hint).toContain('Narrow the exclusion');
    const noted = rules.find(rule => rule.reason.startsWith('CRSOverridden'));
    expect(noted).toMatchObject({ earned: 0, lost: 0, noted: true, passed: true });
    expect(scoreMarkKeys(rules)).toEqual(
      expect.arrayContaining([
        'CRS/shop/baseline',
        'WAFPolicy/shop/storefront',
        'Exclusion/shop/var-921230',
      ])
    );
  });

  it('groups a collection reference and keeps a 0-point info finding', () => {
    const parsed = parsePosture({
      score: { value: 52, grade: 'D' },
      findings: [
        ...findings,
        {
          points: 0,
          reason: 'CrowdSecCollection shop/vpatch has 2 rules',
          ruleCount: 2,
        },
        {
          points: -3,
          reason: 'removes 920350',
          ruleId: 920350,
          crowdSecCollection: 'shop/vpatch',
        },
        { points: 0, reason: 'plain note' },
        { points: -1, reason: 'crowdsec shop/other removes 1', info: true },
      ],
    });
    const rules = scoringRules(parsed?.findings ?? [], [], {
      kind: 'WAFPolicy',
      namespace: 'shop',
      name: 'storefront',
    });
    const info = rules.find(rule => rule.reason.startsWith('CrowdSecCollection'));
    const weakening = rules.find(rule => rule.ruleId === 920350);
    const plain = rules.find(rule => rule.reason === 'plain note');
    const ignoredInfo = rules.find(rule => rule.reason.startsWith('crowdsec'));
    expect(info).toMatchObject({
      earned: 0,
      lost: 0,
      noted: true,
      info: true,
      ruleCount: 2,
      crowdSec: { namespace: 'shop', name: 'vpatch' },
      resource: { kind: 'CrowdSecCollection', namespace: 'shop', name: 'vpatch' },
    });
    expect(info?.hint).toContain('neutral');
    expect(weakening).toMatchObject({
      lost: 3,
      info: false,
      resource: { kind: 'CrowdSecCollection', namespace: 'shop', name: 'vpatch' },
    });
    expect(plain).toMatchObject({ noted: true, info: false, crowdSec: undefined });
    expect(ignoredInfo?.info).toBe(false);
    expect(scoreMarkKeys(rules)).toEqual(
      expect.arrayContaining(['CrowdSecCollection/shop/vpatch', 'CrowdSecCollection/shop/other'])
    );
  });

  it('reads a collection object field and ignores a shape that is not a ref', () => {
    const rules = scoringRules(
      parseFindings([
        {
          points: 0,
          reason: 'collection note',
          source: { kind: 'CrowdSecCollection', namespace: 'shop', name: 'vpatch' },
          info: true,
        },
        {
          points: 0,
          reason: 'untagged',
          info: true,
          crowdSecCollection: { foo: 'bar' },
          csc: 'not-a-pair',
        },
      ]),
      [],
      { kind: 'WAFPolicy', namespace: 'shop', name: 'storefront' }
    );
    const tagged = rules.find(rule => rule.reason === 'collection note');
    const untagged = rules.find(rule => rule.reason === 'untagged');
    expect(tagged?.crowdSec).toEqual({ namespace: 'shop', name: 'vpatch' });
    expect(tagged?.info).toBe(true);
    expect(untagged?.crowdSec).toBeUndefined();
    expect(untagged?.info).toBe(true);
  });
});

describe('diagram score points', () => {
  const resolved = [
    { kind: 'CRS', namespace: 'shop', name: 'baseline' },
    {
      kind: 'RuleSet',
      namespace: 'shop',
      name: 'baseline',
      labels: { 'kubewaf.io/tier': 'baseline' },
    },
    { kind: 'Exclusion', namespace: 'shop', name: 'range-header' },
    { kind: 'SecRule', namespace: 'shop', name: 'note-header' },
    { kind: 'CrowdSecCollection', namespace: 'shop', name: 'vpatch' },
  ];
  const policy = { kind: 'WAFPolicy', namespace: 'shop', name: 'storefront' };

  it('maps findings onto the same nodes as the score breakdown', () => {
    const points = diagramScores(
      [
        { points: 30, reason: 'paranoia 2' },
        { points: 15, reason: 'Blocking' },
        { points: 15, reason: 'baseline RuleSet applied' },
        {
          points: -4,
          reason: 'exclusion shop/range-header removes 921230',
          ruleId: 921230,
        },
        { points: -1, reason: 'SecRule shop/note-header removes a protected rule' },
        {
          points: 0,
          reason: 'CrowdSecCollection shop/vpatch has 2 rules',
          info: true,
          ruleCount: 2,
        },
        { points: -3, reason: 'sampling percentage 50' },
      ],
      resolved,
      policy,
      resolved
    );
    expect(points.nodes['CRS/shop/baseline']).toMatchObject({ plus: 30, minus: 0, net: 30 });
    expect(points.nodes['WAFPolicy/shop/storefront']).toMatchObject({
      plus: 15,
      minus: 0,
      net: 15,
    });
    expect(points.nodes['RuleSet/shop/baseline']).toMatchObject({ plus: 15, minus: 0 });
    expect(points.nodes['Exclusion/shop/range-header'].findings[0]).toMatchObject({
      points: -4,
      ruleId: 921230,
    });
    expect(points.nodes['SecRule/shop/note-header']).toMatchObject({ minus: 1, net: -1 });
    expect(points.nodes['CrowdSecCollection/shop/vpatch']).toMatchObject({
      plus: 0,
      minus: 0,
      net: 0,
    });
    expect(points.other.map(item => item.reason)).toEqual(['sampling percentage 50']);
    expect(points).toMatchObject({ plus: 60, minus: 8, net: 52 });
    expect(formatPoints(5)).toBe('+5');
    expect(formatPoints(-12)).toBe('−12');
    expect(formatPoints(0)).toBe('0');
  });

  it('leaves a finding for an object that is not on the diagram in other', () => {
    const points = diagramScores(
      [{ points: -2, reason: 'exclusion other/missing removes 1', ruleId: 1 }],
      resolved,
      policy,
      resolved
    );
    expect(points.nodes['Exclusion/other/missing']).toBeUndefined();
    expect(points.other[0].reason).toContain('exclusion other/missing');
  });

  it('places request body access exception deductions on the policy', () => {
    const exact =
      'request body access exception 0 disables request body: 8 x exact path 0.5 x methods 0.8 = 3';
    const capped =
      'request body access exception 1 disables request body: 8 x prefix path 0.6 = 5, capped to 3';
    const rules = scoringRules(
      [
        { points: 8, reason: 'request body access' },
        { points: -3, reason: exact },
        { points: -3, reason: capped },
      ],
      resolved,
      policy
    );
    const first = rules.find(rule => rule.reason === exact);
    const second = rules.find(rule => rule.reason === capped);
    expect(first).toMatchObject({
      name: 'Request body exception 0',
      lost: 3,
      passed: false,
      resource: policy,
    });
    expect(first?.hint).toContain('cannot deduct more than 8');
    expect(second).toMatchObject({
      name: 'Request body exception 1',
      lost: 3,
      resource: policy,
    });
    expect(second?.hint).toContain('capped');
    expect(scoreMarkKeys(rules)).toEqual(expect.arrayContaining(['WAFPolicy/shop/storefront']));

    const points = diagramScores(
      [
        { points: 8, reason: 'request body access' },
        { points: -3, reason: exact },
        { points: -3, reason: capped },
      ],
      resolved,
      policy,
      resolved
    );
    expect(points.nodes['WAFPolicy/shop/storefront']).toMatchObject({
      plus: 8,
      minus: 6,
      net: 2,
    });
    expect(points.nodes['WAFPolicy/shop/storefront'].findings.map(item => item.reason)).toEqual([
      'request body access',
      exact,
      capped,
    ]);
    expect(points.other).toEqual([]);
  });

  it('emits no request body exception findings when body access is off', () => {
    const rules = scoringRules(
      [
        { points: 15, reason: 'Blocking' },
        { points: 4, reason: 'RequestOnly inspection' },
      ],
      resolved,
      policy
    );
    expect(rules.find(rule => rule.id === 'request-body')).toMatchObject({
      earned: 0,
      lost: 8,
      passed: false,
    });
    expect(rules.some(rule => rule.reason.includes('request body access exception'))).toBe(false);
    const points = diagramScores(
      [
        { points: 15, reason: 'Blocking' },
        { points: 4, reason: 'RequestOnly inspection' },
      ],
      resolved,
      policy,
      resolved
    );
    expect(points.nodes['WAFPolicy/shop/storefront'].findings.map(item => item.reason)).toEqual([
      'Blocking',
      'RequestOnly inspection',
    ]);
  });
});
