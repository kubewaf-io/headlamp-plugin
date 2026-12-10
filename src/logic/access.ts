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
  return namespaces.filter(namespace => namespaceMayUse(policy, ownerNamespace, namespace));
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
