/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

export interface Condition {
  type: string;
  status: string;
  reason?: string;
  message?: string;
  lastTransitionTime?: string;
  observedGeneration?: number;
}

/** Conditions the operator uses to report that work did not succeed. */
const FAILING_WHEN_FALSE = new Set([
  'Ready',
  'RulesResolved',
  'Accepted',
  'EngineReady',
  'Programmed',
]);

export function asConditions(value: unknown): Condition[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is Condition => {
    if (!item || typeof item !== 'object') {
      return false;
    }
    const record = item as Record<string, unknown>;
    return typeof record.type === 'string' && typeof record.status === 'string';
  });
}

export function findCondition(conditions: Condition[], type: string): Condition | undefined {
  return conditions.find(condition => condition.type === type);
}

/**
 * A condition needs attention when a readiness condition is not True,
 * or when an Exclusion has Expired=True.
 */
export function isFailingCondition(condition: Condition): boolean {
  if (condition.type === 'Expired') {
    return condition.status === 'True';
  }
  if (FAILING_WHEN_FALSE.has(condition.type)) {
    return condition.status !== 'True';
  }
  return condition.status === 'False';
}

export function failingConditions(conditions: Condition[]): Condition[] {
  return conditions.filter(isFailingCondition);
}

export type Tone = 'success' | 'warning' | 'error' | '';

export function conditionTone(condition: Condition | undefined): Tone {
  if (!condition) {
    return 'warning';
  }
  if (condition.type === 'Expired') {
    return condition.status === 'True' ? 'error' : 'success';
  }
  if (condition.status === 'True') {
    return 'success';
  }
  if (condition.status === 'False') {
    return 'error';
  }
  return 'warning';
}

export function conditionLabel(condition: Condition | undefined, missing = 'Not reported'): string {
  if (!condition) {
    return missing;
  }
  const reason = condition.reason ? ` ${condition.reason}` : '';
  return `${condition.status}${reason}`;
}
