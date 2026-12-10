/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { gradeFor, parsePosture, scoreMarkKeys, scoringRules } from './posture';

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
});
