/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

export interface LabelSelectorRequirement {
  key: string;
  operator: string;
  values?: string[];
}

export interface LabelSelector {
  matchLabels?: Record<string, string>;
  matchExpressions?: LabelSelectorRequirement[];
}

/**
 * Kubernetes label selector. An empty selector matches every label set.
 * NotIn and DoesNotExist match when the key is absent, matching the API server.
 */
export function selectorMatches(
  selector: LabelSelector | undefined,
  labels: Record<string, string> | undefined
): boolean {
  const set = labels ?? {};
  if (!selector) {
    return true;
  }
  const matchLabels = selector.matchLabels ?? {};
  for (const [key, value] of Object.entries(matchLabels)) {
    if (set[key] !== value) {
      return false;
    }
  }
  for (const requirement of selector.matchExpressions ?? []) {
    if (!requirementMatches(requirement, set)) {
      return false;
    }
  }
  return true;
}

function requirementMatches(
  requirement: LabelSelectorRequirement,
  labels: Record<string, string>
): boolean {
  const value = labels[requirement.key];
  const present = Object.prototype.hasOwnProperty.call(labels, requirement.key);
  const values = requirement.values ?? [];
  switch (requirement.operator) {
    case 'In':
      return present && values.includes(value);
    case 'NotIn':
      return !present || !values.includes(value);
    case 'Exists':
      return present;
    case 'DoesNotExist':
      return !present;
    default:
      return false;
  }
}

export function formatSelector(selector: LabelSelector | undefined): string {
  if (!selector) {
    return '';
  }
  const parts: string[] = [];
  for (const [key, value] of Object.entries(selector.matchLabels ?? {})) {
    parts.push(`${key}=${value}`);
  }
  for (const requirement of selector.matchExpressions ?? []) {
    const values = (requirement.values ?? []).join(', ');
    parts.push(
      values
        ? `${requirement.key} ${requirement.operator} (${values})`
        : `${requirement.key} ${requirement.operator}`
    );
  }
  return parts.join(', ');
}
