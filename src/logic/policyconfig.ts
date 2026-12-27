/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { asRecord, asString } from './objects';
import { AuditEngine, AuditSpec, LoggingSpec, MetricsSpec } from './types';

/** Composer version that accepts SecAuditLogType envoy and the metrics keys. */
export const COMPOSER_AUDIT_METRICS_MIN = '0.18';

const AUDIT_ENGINES: AuditEngine[] = ['Off', 'RelevantOnly', 'On'];
const AUDIT_PARTS = /^[AHKZ]{1,16}$/;

export interface AuditView {
  /** Raw engine, or Off when unset. */
  engine: string;
  /** True when engine is RelevantOnly or On. */
  enabled: boolean;
  parts: string;
  partsValid: boolean;
}

export interface MetricsView {
  ruleMatches: boolean;
  matchedRulesMetadata: boolean;
  enabled: boolean;
}

export function parseLogging(spec: Record<string, unknown>): LoggingSpec {
  const logging = asRecord(spec.logging);
  if (!logging) {
    return {};
  }
  const parsed: LoggingSpec = {};
  const level = asString(logging.level);
  if (level) {
    parsed.level = level;
  }
  if (typeof logging.matchedValues === 'boolean') {
    parsed.matchedValues = logging.matchedValues;
  }
  const audit = parseAudit(logging.audit);
  if (audit) {
    parsed.audit = audit;
  }
  return parsed;
}

export function parseAudit(value: unknown): AuditSpec | undefined {
  const record = asRecord(value);
  if (!record) {
    return undefined;
  }
  const audit: AuditSpec = {};
  const engine = asString(record.engine);
  if (engine) {
    audit.engine = engine;
  }
  const parts = asString(record.parts);
  if (parts) {
    audit.parts = parts;
  }
  return audit;
}

export function parseMetrics(spec: Record<string, unknown>): MetricsSpec {
  const metrics = asRecord(spec.metrics);
  if (!metrics) {
    return {};
  }
  const parsed: MetricsSpec = {};
  if (typeof metrics.ruleMatches === 'boolean') {
    parsed.ruleMatches = metrics.ruleMatches;
  }
  if (typeof metrics.matchedRulesMetadata === 'boolean') {
    parsed.matchedRulesMetadata = metrics.matchedRulesMetadata;
  }
  return parsed;
}

/** Unset or Off is Off. An unknown engine is kept so the page can show it. */
export function auditEngineOf(spec: Record<string, unknown>): string {
  const engine = parseLogging(spec).audit?.engine;
  return engine || 'Off';
}

export function auditEnabled(spec: Record<string, unknown>): boolean {
  const engine = auditEngineOf(spec);
  return engine === 'RelevantOnly' || engine === 'On';
}

export function auditPartsValid(parts: string): boolean {
  return AUDIT_PARTS.test(parts);
}

export function isKnownAuditEngine(engine: string): engine is AuditEngine {
  return AUDIT_ENGINES.includes(engine as AuditEngine);
}

export function auditView(spec: Record<string, unknown>): AuditView {
  const audit = parseLogging(spec).audit;
  const engine = audit?.engine || 'Off';
  const parts = audit?.parts ?? '';
  return {
    engine,
    enabled: engine === 'RelevantOnly' || engine === 'On',
    parts,
    partsValid: parts === '' || auditPartsValid(parts),
  };
}

export function metricsView(spec: Record<string, unknown>): MetricsView {
  const metrics = parseMetrics(spec);
  const ruleMatches = metrics.ruleMatches === true;
  const matchedRulesMetadata = metrics.matchedRulesMetadata === true;
  return {
    ruleMatches,
    matchedRulesMetadata,
    enabled: ruleMatches || matchedRulesMetadata,
  };
}

/** Compact audit label for summary rows and the policy diagram. */
export function auditSummary(spec: Record<string, unknown>): string {
  const view = auditView(spec);
  if (!view.parts) {
    return view.engine;
  }
  return `${view.engine} · ${view.parts}`;
}

/** Compact metrics label. Both flags default false. */
export function metricsSummary(spec: Record<string, unknown>): string {
  const view = metricsView(spec);
  if (!view.enabled) {
    return 'Off';
  }
  const parts: string[] = [];
  if (view.ruleMatches) {
    parts.push('rule matches');
  }
  if (view.matchedRulesMetadata) {
    parts.push('matched rules metadata');
  }
  return parts.join(', ');
}

/** Diagram detail when audit or metrics leave the default. */
export function policyConfigDiagramDetail(spec: Record<string, unknown>): string {
  const bits: string[] = [];
  const audit = auditView(spec);
  if (audit.enabled) {
    bits.push(`audit ${audit.engine}`);
  }
  if (metricsView(spec).enabled) {
    bits.push('metrics on');
  }
  return bits.join(' · ');
}

export function needsComposer018(spec: Record<string, unknown>): boolean {
  return auditEnabled(spec) || metricsView(spec).enabled;
}
