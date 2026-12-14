/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { LabelSelector, selectorMatches } from './selector';

export type NamespaceFrom = 'Same' | 'All' | 'Selector' | '';

export interface AllowedNamespaces {
  from?: NamespaceFrom;
  selector?: LabelSelector;
}

export interface NamespaceInfo {
  name: string;
  labels?: Record<string, string>;
}

export function namespaceFrom(policy: AllowedNamespaces | undefined): 'Same' | 'All' | 'Selector' {
  const from = policy?.from;
  if (from === 'All' || from === 'Selector' || from === 'Same') {
    return from;
  }
  return 'Same';
}

/**
 * The object's own namespace is always allowed. Other namespaces follow
 * spec.allowedNamespaces, the same decision as wafv1alpha1.Permit.
 */
export function namespaceMayUse(
  policy: AllowedNamespaces | undefined,
  ownerNamespace: string,
  consumer: NamespaceInfo
): boolean {
  if (consumer.name === ownerNamespace) {
    return true;
  }
  const from = namespaceFrom(policy);
  if (from === 'All') {
    return consumer.name !== '' && ownerNamespace !== '';
  }
  if (from === 'Same') {
    return false;
  }
  return selectorMatches(policy?.selector, consumer.labels);
}

export function namespacesThatMayUse(
  policy: AllowedNamespaces | undefined,
  ownerNamespace: string,
  namespaces: NamespaceInfo[]
): NamespaceInfo[] {
  const allowed = namespaces.filter(namespace =>
    namespaceMayUse(policy, ownerNamespace, namespace)
  );
  // The object's own namespace is always allowed, even when the namespace list omitted it.
  if (ownerNamespace !== '' && !allowed.some(namespace => namespace.name === ownerNamespace)) {
    allowed.push({ name: ownerNamespace });
  }
  return allowed;
}

/** Rows for the "who may use this object" table, sorted by namespace name. */
export function referenceableNamespaces(
  policy: AllowedNamespaces | undefined,
  ownerNamespace: string,
  namespaces: NamespaceInfo[]
): NamespaceInfo[] {
  return [...namespacesThatMayUse(policy, ownerNamespace, namespaces)].sort((left, right) =>
    left.name.localeCompare(right.name)
  );
}

/** Page sizes for the namespaces that may reference an object. */
export const NAMESPACE_PAGE_SIZES = [10, 25, 50] as const;

export const DEFAULT_NAMESPACE_PAGE_SIZE = NAMESPACE_PAGE_SIZES[0];

export function namespacePage<T>(items: readonly T[], page: number, rowsPerPage: number): T[] {
  const size = rowsPerPage > 0 ? rowsPerPage : DEFAULT_NAMESPACE_PAGE_SIZE;
  const index = Number.isFinite(page) && page > 0 ? Math.floor(page) : 0;
  return items.slice(index * size, index * size + size);
}

export function allowedNamespacesSummary(
  policy: AllowedNamespaces | undefined,
  ownerNamespace: string,
  namespaces: NamespaceInfo[]
): string {
  const from = namespaceFrom(policy);
  if (from === 'All') {
    return 'Every namespace may reference this object. Its own namespace is always included.';
  }
  if (from === 'Same') {
    return `Only ${ownerNamespace || 'this namespace'} may reference this object.`;
  }
  const allowed = namespacesThatMayUse(policy, ownerNamespace, namespaces);
  const names = allowed.map(namespace => namespace.name).sort();
  if (names.length === 0) {
    return 'No visible namespace matches this selector.';
  }
  return `Namespaces that may reference this object: ${names.join(', ')}.`;
}
