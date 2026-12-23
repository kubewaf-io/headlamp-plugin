/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { ApiProxy, K8s } from '@kinvolk/headlamp-plugin/lib';
import { useEffect, useState } from 'react';
import { KINDS } from './kinds';
import { NamespaceInfo } from './logic/access';
import { CrdState, loadCrdState } from './logic/crd';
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

export type { CrdState };
export { crdInstalled } from './logic/crd';

/** Detects kubeWAF CRDs from API group discovery on the current cluster. */
export function useCrdState(): CrdState {
  const cluster = K8s.useCluster();
  const [state, setState] = useState<CrdState>({ loading: true });

  useEffect(() => {
    let cancelled = false;
    setState({ loading: true });
    loadCrdState(path =>
      ApiProxy.request(path, cluster ? { method: 'GET', cluster } : { method: 'GET' }, true, true)
    )
      .then(next => {
        if (!cancelled) {
          setState(next);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setState({ loading: false });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [cluster]);

  return state;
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
