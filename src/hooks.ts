/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { K8s } from '@kinvolk/headlamp-plugin/lib';
import { KINDS } from './kinds';
import { NamespaceInfo } from './logic/access';
import { IndexedObject, indexObjects, KubeBody } from './logic/objects';
import {
  CrowdSecCollection,
  CRS,
  Exclusion,
  Include,
  RuleSet,
  SecAction,
  SecRule,
  WAFPolicy,
} from './resources';

export interface ListedObject {
  jsonData: {
    apiVersion?: string;
    kind?: string;
    spec?: unknown;
    status?: unknown;
  };
  metadata?: {
    name?: string;
    namespace?: string;
    labels?: Record<string, string>;
    uid?: string;
  };
}

export interface CrdState {
  loading: boolean;
  /** Undefined when CRDs could not be listed. */
  names?: Set<string>;
}

export function useCrdState(): CrdState {
  const [crds, error] = K8s.ResourceClasses.CustomResourceDefinition.useList();
  if (!crds && !error) {
    return { loading: true };
  }
  if (!crds) {
    return { loading: false };
  }
  const names = new Set<string>();
  for (const crd of crds) {
    const name = crd.metadata?.name;
    if (name) {
      names.add(name);
    }
  }
  return { loading: false, names };
}

export function crdInstalled(state: CrdState, crdName: string): boolean | undefined {
  if (state.loading || !state.names) {
    return undefined;
  }
  return state.names.has(crdName);
}

export interface Catalog {
  loading: boolean;
  index: Map<string, IndexedObject>;
  namespaces: NamespaceInfo[];
  items: ListedObject[];
}

function asBody(item: ListedObject): KubeBody {
  return {
    apiVersion: item.jsonData.apiVersion,
    kind: item.jsonData.kind,
    metadata: {
      name: item.metadata?.name,
      namespace: item.metadata?.namespace,
      labels: item.metadata?.labels,
      uid: item.metadata?.uid,
    },
    spec: recordOrUndefined(item.jsonData.spec),
    status: recordOrUndefined(item.jsonData.status),
  };
}

function recordOrUndefined(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

/** Lists every kubeWAF kind plus Namespace. */
export function useCatalog(): Catalog {
  const [policies, policyError] = WAFPolicy.useList();
  const [ruleSets, ruleSetError] = RuleSet.useList();
  const [crs, crsError] = CRS.useList();
  const [includes, includeError] = Include.useList();
  const [exclusions, exclusionError] = Exclusion.useList();
  const [collections, collectionError] = CrowdSecCollection.useList();
  const [rules, ruleError] = SecRule.useList();
  const [actions, actionError] = SecAction.useList();
  const [namespaces, namespaceError] = K8s.ResourceClasses.Namespace.useList();
  const lists = [policies, ruleSets, crs, includes, exclusions, collections, rules, actions];
  const errors = [
    policyError,
    ruleSetError,
    crsError,
    includeError,
    exclusionError,
    collectionError,
    ruleError,
    actionError,
  ];
  const items = lists.flatMap(list => list ?? []);
  const loading =
    lists.some((list, index) => !list && !errors[index]) || (!namespaces && !namespaceError);
  return {
    loading,
    index: indexObjects(items.map(asBody)),
    namespaces: (namespaces ?? []).map(namespace => ({
      name: namespace.metadata?.name ?? '',
      labels: namespace.metadata?.labels,
    })),
    items,
  };
}

export function countByKind(items: ListedObject[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const kind of KINDS) {
    counts[kind.kind] = 0;
  }
  for (const item of items) {
    const kind = item.jsonData.kind;
    if (kind) {
      counts[kind] = (counts[kind] ?? 0) + 1;
    }
  }
  return counts;
}
