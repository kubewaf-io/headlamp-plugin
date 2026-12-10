/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { apiVersionFor, WAF_GROUP } from '../kinds';

export type ExclusionScope = 'rule' | 'variable' | 'path';

export interface ExclusionDraft {
  name: string;
  namespace: string;
  reason: string;
  ruleId: number;
  scope: ExclusionScope;
  variable: string;
  path: string;
  pathType: 'exact' | 'prefix';
  method: string;
  limitMethod: boolean;
}

export interface ExclusionResource {
  apiVersion: string;
  kind: 'Exclusion';
  metadata: { name: string; namespace: string };
  spec: {
    reason: string;
    rules: { ids: number[] };
    targets?: string[];
    match?: {
      paths?: { exact?: string; prefix?: string }[];
      methods?: string[];
    };
  };
}

const BARE_COLLECTIONS = new Set([
  'ARGS',
  'ARGS_GET',
  'ARGS_POST',
  'ARGS_NAMES',
  'REQUEST_HEADERS',
  'REQUEST_HEADERS_NAMES',
  'REQUEST_BODY',
  'REQUEST_COOKIES',
  'REQUEST_COOKIES_NAMES',
  'XML',
  'JSON',
]);

const METHODS = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
  'TRACE',
  'CONNECT',
]);

/** Ids the chart refuses to exclude. Ranges are inclusive. */
const PROTECTED: Array<{ start: number; end: number }> = [
  { start: 949110, end: 949110 },
  { start: 959100, end: 959100 },
  { start: 980000, end: 980999 },
  { start: 901000, end: 901999 },
];

export function isProtectedRule(id: number): boolean {
  return PROTECTED.some(range => id >= range.start && id <= range.end);
}

export function protectedRuleMessage(id: number): string | undefined {
  if (!isProtectedRule(id)) {
    return undefined;
  }
  return `Rule ${id} is in the operator's protected set and cannot be excluded.`;
}

export function targetError(target: string): string | undefined {
  if (!target) {
    return 'Choose a variable such as REQUEST_HEADERS:range.';
  }
  const colon = target.indexOf(':');
  if (colon <= 0 || colon === target.length - 1) {
    return 'A target is collection:key. A bare collection such as ARGS is rejected.';
  }
  const collection = target.slice(0, colon);
  if (!/^[A-Z][A-Z0-9_]*$/.test(collection)) {
    return 'The collection name must be an uppercase SecLang variable.';
  }
  if (BARE_COLLECTIONS.has(target)) {
    return 'A bare collection is rejected. Name the key, for example ARGS:id.';
  }
  return undefined;
}

export function nameError(name: string): string | undefined {
  if (!name) {
    return 'Name is required.';
  }
  if (name.length > 63) {
    return 'Name must be 63 characters or fewer.';
  }
  if (!/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(name)) {
    return 'Name must be a DNS label: lowercase letters, digits, and hyphens.';
  }
  return undefined;
}

export function suggestExclusionName(ruleId: string, scope: ExclusionScope): string {
  const id = ruleId.replace(/[^0-9]/g, '') || 'rule';
  const prefix = scope === 'variable' ? 'var' : scope === 'path' ? 'path' : 'rule';
  return `${prefix}-${id}`.slice(0, 63);
}

export function buildExclusion(draft: ExclusionDraft): ExclusionResource {
  const spec: ExclusionResource['spec'] = {
    reason: draft.reason.trim(),
    rules: { ids: [draft.ruleId] },
  };
  if (draft.scope === 'variable') {
    spec.targets = [draft.variable.trim()];
  }
  if (draft.scope === 'path') {
    const path = draft.path.trim();
    spec.match = {
      paths: [draft.pathType === 'prefix' ? { prefix: path } : { exact: path }],
    };
    if (draft.limitMethod && draft.method && METHODS.has(draft.method)) {
      spec.match.methods = [draft.method];
    }
  }
  return {
    apiVersion: apiVersionFor(WAF_GROUP),
    kind: 'Exclusion',
    metadata: { name: draft.name.trim(), namespace: draft.namespace.trim() },
    spec,
  };
}

export function exclusionYaml(resource: ExclusionResource): string {
  const lines = [
    `apiVersion: ${resource.apiVersion}`,
    `kind: ${resource.kind}`,
    'metadata:',
    `  name: ${yamlScalar(resource.metadata.name)}`,
    `  namespace: ${yamlScalar(resource.metadata.namespace)}`,
    'spec:',
    `  reason: ${yamlScalar(resource.spec.reason)}`,
    '  rules:',
    '    ids:',
    ...resource.spec.rules.ids.map(id => `      - ${id}`),
  ];
  if (resource.spec.targets && resource.spec.targets.length > 0) {
    lines.push('  targets:');
    for (const target of resource.spec.targets) {
      lines.push(`    - ${yamlScalar(target)}`);
    }
  }
  if (resource.spec.match) {
    lines.push('  match:');
    if (resource.spec.match.paths) {
      lines.push('    paths:');
      for (const path of resource.spec.match.paths) {
        if (path.exact) {
          lines.push(`      - exact: ${yamlScalar(path.exact)}`);
        } else if (path.prefix) {
          lines.push(`      - prefix: ${yamlScalar(path.prefix)}`);
        }
      }
    }
    if (resource.spec.match.methods) {
      lines.push('    methods:');
      for (const method of resource.spec.match.methods) {
        lines.push(`      - ${method}`);
      }
    }
  }
  return `${lines.join('\n')}\n`;
}

export function draftErrors(draft: ExclusionDraft): string[] {
  const errors = [
    nameError(draft.name),
    draft.namespace ? undefined : 'Namespace is required.',
    draft.reason.trim() ? undefined : 'A reason is required.',
    Number.isInteger(draft.ruleId) && draft.ruleId > 0
      ? undefined
      : 'Rule id must be a positive integer.',
    protectedRuleMessage(draft.ruleId),
  ];
  if (draft.scope === 'variable') {
    errors.push(targetError(draft.variable.trim()));
  }
  if (draft.scope === 'path') {
    if (!draft.path.trim().startsWith('/')) {
      errors.push('Path must start with /.');
    }
  }
  return errors.filter((item): item is string => Boolean(item));
}

function yamlScalar(value: string): string {
  if (value === '') {
    return '""';
  }
  if (/[:#{}[\],&*!|>'"%@`]|^\s|\s$/.test(value) || value.includes('\n')) {
    return JSON.stringify(value);
  }
  return value;
}

export function scopeExplanation(scope: ExclusionScope): string {
  switch (scope) {
    case 'rule':
      return 'The whole rule is removed for every request. The compiler emits SecRuleRemoveById. This is the broadest choice.';
    case 'variable':
      return 'The rule stays active, but it no longer inspects one variable. The compiler emits SecRuleUpdateTargetById. Use the variable name from the log, such as REQUEST_HEADERS:range.';
    case 'path':
      return 'The rule is removed only for one path. The compiler emits a phase-1 rule with ctl:ruleRemoveById before the CRS include. Other paths keep the rule.';
    default:
      return '';
  }
}
