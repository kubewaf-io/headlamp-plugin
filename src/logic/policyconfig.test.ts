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
  auditEnabled,
  auditEngineOf,
  auditPartsValid,
  auditSummary,
  auditView,
  metricsSummary,
  metricsView,
  needsComposer018,
  parseAudit,
  parseLogging,
  parseMetrics,
  policyConfigDiagramDetail,
} from './policyconfig';
import { WAFPolicySpec } from './types';

const enabled: WAFPolicySpec = {
  logging: {
    level: 'Normal',
    audit: { engine: 'RelevantOnly', parts: 'AHZ' },
  },
  metrics: { ruleMatches: true, matchedRulesMetadata: true },
};

describe('WAFPolicy logging.audit and metrics', () => {
  it('defaults audit to Off and both metrics flags to false when unset', () => {
    expect(parseLogging({})).toEqual({});
    expect(parseAudit(undefined)).toBeUndefined();
    expect(parseMetrics({})).toEqual({});
    expect(auditEngineOf({})).toBe('Off');
    expect(auditEnabled({})).toBe(false);
    expect(auditView({})).toEqual({
      engine: 'Off',
      enabled: false,
      parts: '',
      partsValid: true,
    });
    expect(metricsView({})).toEqual({
      ruleMatches: false,
      matchedRulesMetadata: false,
      enabled: false,
    });
    expect(auditSummary({})).toBe('Off');
    expect(metricsSummary({})).toBe('Off');
    expect(needsComposer018({})).toBe(false);
    expect(policyConfigDiagramDetail({})).toBe('');
  });

  it('treats an explicit Off engine as disabled even when parts are set', () => {
    const spec = { logging: { audit: { engine: 'Off', parts: 'AHKZ' } } };
    expect(auditEngineOf(spec)).toBe('Off');
    expect(auditEnabled(spec)).toBe(false);
    expect(auditSummary(spec)).toBe('Off · AHKZ');
    expect(needsComposer018(spec)).toBe(false);
    expect(policyConfigDiagramDetail(spec)).toBe('');
  });

  it('reads RelevantOnly and On, including optional parts', () => {
    expect(auditView(enabled as Record<string, unknown>)).toEqual({
      engine: 'RelevantOnly',
      enabled: true,
      parts: 'AHZ',
      partsValid: true,
    });
    expect(auditSummary(enabled as Record<string, unknown>)).toBe('RelevantOnly · AHZ');
    expect(auditView({ logging: { audit: { engine: 'On' } } })).toMatchObject({
      engine: 'On',
      enabled: true,
      parts: '',
    });
    expect(auditSummary({ logging: { audit: { engine: 'On' } } })).toBe('On');
  });

  it('reads metrics flags independently and omits false from the summary', () => {
    expect(metricsView(enabled as Record<string, unknown>)).toEqual({
      ruleMatches: true,
      matchedRulesMetadata: true,
      enabled: true,
    });
    expect(metricsSummary(enabled as Record<string, unknown>)).toBe(
      'rule matches, matched rules metadata'
    );
    expect(metricsSummary({ metrics: { ruleMatches: true } })).toBe('rule matches');
    expect(metricsSummary({ metrics: { matchedRulesMetadata: true } })).toBe(
      'matched rules metadata'
    );
    expect(metricsView({ metrics: { ruleMatches: false, matchedRulesMetadata: false } })).toEqual({
      ruleMatches: false,
      matchedRulesMetadata: false,
      enabled: false,
    });
    expect(metricsSummary({ metrics: { ruleMatches: false } })).toBe('Off');
  });

  it('requires composer 0.18 when audit or either metrics flag is on', () => {
    expect(needsComposer018(enabled as Record<string, unknown>)).toBe(true);
    expect(needsComposer018({ logging: { audit: { engine: 'On' } } })).toBe(true);
    expect(needsComposer018({ metrics: { matchedRulesMetadata: true } })).toBe(true);
    expect(policyConfigDiagramDetail(enabled as Record<string, unknown>)).toBe(
      'audit RelevantOnly · metrics on'
    );
    expect(policyConfigDiagramDetail({ metrics: { ruleMatches: true } })).toBe('metrics on');
  });

  it('accepts A, H, K, and Z parts and rejects other letters', () => {
    expect(auditPartsValid('AHKZ')).toBe(true);
    expect(auditPartsValid('A')).toBe(true);
    expect(auditPartsValid('B')).toBe(false);
    expect(auditPartsValid('ahz')).toBe(false);
    expect(auditPartsValid('')).toBe(false);
    expect(auditView({ logging: { audit: { engine: 'On', parts: 'B' } } }).partsValid).toBe(false);
  });

  it('drops logging and metrics values that are not objects or booleans', () => {
    expect(parseLogging({ logging: 'debug' })).toEqual({});
    expect(parseAudit('On')).toBeUndefined();
    expect(parseMetrics({ metrics: true })).toEqual({});
    expect(parseLogging({ logging: { audit: { engine: 1, parts: ['A'] } } })).toEqual({
      audit: {},
    });
    expect(metricsView({ metrics: { ruleMatches: 'true' } }).ruleMatches).toBe(false);
  });
});
