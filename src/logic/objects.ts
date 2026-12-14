/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { SECLANG_GROUP, WAF_GROUP } from '../kinds';
import { AllowedNamespaces } from './access';
import { Condition } from './conditions';
import { LabelSelector } from './selector';

export interface ObjectMetadata {
  name?: string;
  namespace?: string;
  labels?: Record<string, string>;
  uid?: string;
  creationTimestamp?: string;
  generation?: number;
}

export interface ObjectRef {
  group?: string;
  kind?: string;
  name?: string;
  namespace?: string;
  selector?: LabelSelector;
}

export interface RuleSelector {
  kind?: string;
  name?: string;
  selector?: LabelSelector;
}

export interface KubeBody {
  apiVersion?: string;
  kind?: string;
  metadata?: ObjectMetadata;
  spec?: Record<string, unknown>;
  status?: Record<string, unknown>;
}

export interface IndexedObject {
  kind: string;
  namespace: string;
  name: string;
  labels: Record<string, string>;
  spec: Record<string, unknown>;
  status: Record<string, unknown>;
  body: KubeBody;
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

export function asString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

export function asNumber(value: unknown): number | undefined {
  return typeof value === 'number' ? value : undefined;
}

export function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is string => typeof item === 'string');
}

export function metadataOf(body: KubeBody | undefined): ObjectMetadata {
  return body?.metadata ?? {};
}

export function specOf(body: { spec?: unknown } | undefined): Record<string, unknown> {
  return asRecord(body?.spec) ?? {};
}

export function statusOf(body: { status?: unknown } | undefined): Record<string, unknown> {
  return asRecord(body?.status) ?? {};
}

export function indexObjects(bodies: KubeBody[]): Map<string, IndexedObject> {
  const index = new Map<string, IndexedObject>();
  for (const body of bodies) {
    const kind = body.kind ?? '';
    const meta = metadataOf(body);
    const namespace = meta.namespace ?? '';
    const name = meta.name ?? '';
    if (!kind || !name) {
      continue;
    }
    index.set(objectKey(kind, namespace, name), {
      kind,
      namespace,
      name,
      labels: meta.labels ?? {},
      spec: specOf(body),
      status: statusOf(body),
      body,
    });
  }
  return index;
}

export function objectKey(kind: string, namespace: string, name: string): string {
  return `${kind}/${namespace}/${name}`;
}

export function allowedNamespacesOf(spec: Record<string, unknown>): AllowedNamespaces {
  const value = asRecord(spec.allowedNamespaces);
  if (!value) {
    return {};
  }
  const from = value.from;
  return {
    from: from === 'All' || from === 'Selector' || from === 'Same' ? from : '',
    selector: asRecord(value.selector) as LabelSelector | undefined,
  };
}

export function conditionsFromStatus(status: Record<string, unknown>): Condition[] {
  const value = status.conditions;
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is Condition => {
    const record = asRecord(item);
    return !!record && typeof record.type === 'string' && typeof record.status === 'string';
  });
}

export function groupForKind(kind: string): string | undefined {
  switch (kind) {
    case 'SecRule':
    case 'SecAction':
      return SECLANG_GROUP;
    case 'RuleSet':
    case 'Include':
    case 'CRS':
    case 'Exclusion':
    case 'CrowdSecCollection':
      return WAF_GROUP;
    default:
      return undefined;
  }
}

/** Kinds whose Ready condition the resolver requires before a policy can use them. */
export function kindRequiresReady(kind: string): boolean {
  return (
    kind === 'SecRule' ||
    kind === 'SecAction' ||
    kind === 'Include' ||
    kind === 'Exclusion' ||
    kind === 'CrowdSecCollection'
  );
}

export function objectRefs(value: unknown): ObjectRef[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map(item => asObjectRef(asRecord(item)));
}

export function ruleSelectors(value: unknown): RuleSelector[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map(item => {
    const record = asRecord(item) ?? {};
    return {
      kind: asString(record.kind),
      name: asString(record.name),
      selector: asRecord(record.selector) as LabelSelector | undefined,
    };
  });
}

function asObjectRef(record: Record<string, unknown> | undefined): ObjectRef {
  const source = record ?? {};
  return {
    group: asString(source.group),
    kind: asString(source.kind),
    name: asString(source.name),
    namespace: asString(source.namespace),
    selector: asRecord(source.selector) as LabelSelector | undefined,
  };
}
