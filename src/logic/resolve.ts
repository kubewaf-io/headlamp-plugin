/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { AllowedNamespaces, NamespaceInfo, namespaceMayUse } from './access';
import { findCondition } from './conditions';
import { crowdSecDetail } from './crowdsec';
import {
  conditionsFromStatus,
  groupForKind,
  IndexedObject,
  kindRequiresReady,
  KubeBody,
  objectKey,
  ObjectRef,
  objectRefs,
  ruleSelectors,
  specOf,
} from './objects';
import { selectorMatches } from './selector';

const MAX_DEPTH = 8;
const MAX_EXPANDED = 128;

export interface ResolvedNode {
  kind: string;
  namespace: string;
  name: string;
  via: string;
  status: 'ok' | 'warning' | 'error';
  statusText: string;
  detail: string;
  object?: IndexedObject;
}

export interface PolicyResolution {
  ruleSets: ResolvedNode[];
  objects: ResolvedNode[];
  issues: string[];
}

interface WalkState {
  index: Map<string, IndexedObject>;
  namespaces: Map<string, NamespaceInfo>;
  seen: Set<string>;
  stack: string[];
  count: number;
  ruleSets: ResolvedNode[];
  objects: ResolvedNode[];
  issues: string[];
}

/**
 * Walk spec.customRules and spec.ruleSetRefs the way the operator resolver does.
 * Missing and forbidden objects stay in the result so the diagram can show them.
 * The controller stops at the first error and writes that onto RulesResolved.
 */
export function resolvePolicy(
  policy: KubeBody,
  index: Map<string, IndexedObject>,
  namespaces: NamespaceInfo[]
): PolicyResolution {
  const spec = specOf(policy);
  const state: WalkState = {
    index,
    namespaces: new Map(namespaces.map(namespace => [namespace.name, namespace])),
    seen: new Set<string>(),
    stack: [],
    count: 0,
    ruleSets: [],
    objects: [],
    issues: [],
  };
  const from = {
    kind: 'WAFPolicy',
    namespace: policy.metadata?.namespace ?? '',
    name: policy.metadata?.name ?? '',
  };
  for (const selector of ruleSelectors(spec.customRules)) {
    const group = groupForKind(selector.kind ?? '');
    expandRef(
      state,
      from,
      {
        group,
        kind: selector.kind,
        name: selector.name,
        selector: selector.selector,
      },
      0,
      false,
      'custom rule'
    );
  }
  for (const ref of objectRefs(spec.ruleSetRefs)) {
    expandRef(state, from, ref, 0, true, 'rule set');
  }
  return { ruleSets: state.ruleSets, objects: state.objects, issues: state.issues };
}

interface Referrer {
  kind: string;
  namespace: string;
  name: string;
}

function expandRef(
  state: WalkState,
  from: Referrer,
  ref: ObjectRef,
  depth: number,
  setOnly: boolean,
  via: string
) {
  const kind = ref.kind ?? '';
  const group = groupForKind(kind);
  if (!group || ref.group !== group) {
    state.issues.push(
      `${via}: group ${ref.group || '(empty)'} does not match kind ${kind || '(empty)'}`
    );
    return;
  }
  if (setOnly && kind !== 'RuleSet') {
    state.issues.push(`${via}: ${kind} is not a RuleSet`);
    return;
  }
  const named = Boolean(ref.name);
  const selected = Boolean(ref.selector);
  if (named === selected) {
    state.issues.push(`${via}: set exactly one of name or selector`);
    return;
  }
  if (selected) {
    if (ref.namespace) {
      state.issues.push(`${via}: a selector cannot set namespace`);
      return;
    }
    const names = [...state.index.values()]
      .filter(
        item =>
          item.kind === kind &&
          item.namespace === from.namespace &&
          selectorMatches(ref.selector, item.labels)
      )
      .map(item => item.name)
      .sort();
    if (names.length === 0) {
      state.issues.push(`${via}: selector matched no ${kind}`);
      state.objects.push({
        kind,
        namespace: from.namespace,
        name: '(no match)',
        via,
        status: 'error',
        statusText: 'SelectorEmpty',
        detail: 'The selector matched no objects',
      });
      return;
    }
    for (const name of names) {
      expandOne(state, from, kind, from.namespace, name, depth, via);
    }
    return;
  }
  const namespace = ref.namespace || from.namespace;
  expandOne(state, from, kind, namespace, ref.name ?? '', depth, via);
}

function expandOne(
  state: WalkState,
  from: Referrer,
  kind: string,
  namespace: string,
  name: string,
  depth: number,
  via: string
) {
  if (state.count >= MAX_EXPANDED) {
    state.issues.push(`expansion stopped at ${MAX_EXPANDED} objects`);
    return;
  }
  const id = objectKey(kind, namespace, name);
  if (state.stack.includes(id)) {
    state.issues.push(`reference cycle: ${[...state.stack, id].join(' -> ')}`);
    return;
  }
  if (state.seen.has(id)) {
    state.issues.push(`${kind} ${namespace}/${name} is already included`);
    return;
  }
  state.seen.add(id);
  state.count += 1;

  const object = state.index.get(id);
  if (!object) {
    const node: ResolvedNode = {
      kind,
      namespace,
      name,
      via,
      status: 'error',
      statusText: 'NotFound',
      detail: `${kind} ${namespace}/${name} was not found`,
    };
    (kind === 'RuleSet' ? state.ruleSets : state.objects).push(node);
    state.issues.push(node.detail);
    return;
  }

  const permitted = namespaceMayUse(
    allowedOf(object),
    namespace,
    state.namespaces.get(from.namespace) ?? { name: from.namespace }
  );
  if (!permitted) {
    const node: ResolvedNode = {
      kind,
      namespace,
      name,
      via,
      status: 'error',
      statusText: 'RefNotPermitted',
      detail: `${kind} ${namespace}/${name} is not permitted from namespace ${from.namespace}`,
      object,
    };
    (kind === 'RuleSet' ? state.ruleSets : state.objects).push(node);
    state.issues.push(node.detail);
    return;
  }

  if (kindRequiresReady(kind)) {
    const ready = findCondition(conditionsFromStatus(object.status), 'Ready');
    if (!ready || ready.status !== 'True') {
      const node: ResolvedNode = {
        kind,
        namespace,
        name,
        via,
        status: 'error',
        statusText: ready ? 'NotReady' : 'NotReady',
        detail: ready?.message || `${kind} ${namespace}/${name} is not Ready`,
        object,
      };
      state.objects.push(node);
      state.issues.push(node.detail);
      return;
    }
  }

  const node = describeNode(object, via);
  if (kind === 'RuleSet') {
    state.ruleSets.push(node);
    if (depth >= MAX_DEPTH) {
      state.issues.push(`RuleSet nesting is deeper than ${MAX_DEPTH}`);
      return;
    }
    state.stack.push(id);
    const next = { kind: 'RuleSet', namespace, name };
    for (const child of objectRefs(object.spec.ruleRefs)) {
      expandRef(state, next, child, depth + 1, false, `${namespace}/${name}`);
    }
    state.stack.pop();
    return;
  }
  state.objects.push(node);
}

function allowedOf(object: IndexedObject): AllowedNamespaces {
  if (object.kind === 'SecRule' || object.kind === 'SecAction') {
    return { from: 'Same' };
  }
  const value = object.spec.allowedNamespaces;
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return {};
  }
  const record = value as Record<string, unknown>;
  const from = record.from;
  return {
    from: from === 'All' || from === 'Selector' || from === 'Same' ? from : '',
    selector:
      record.selector && typeof record.selector === 'object'
        ? (record.selector as AllowedNamespaces['selector'])
        : undefined,
  };
}

function describeNode(object: IndexedObject, via: string): ResolvedNode {
  return {
    kind: object.kind,
    namespace: object.namespace,
    name: object.name,
    via,
    status: 'ok',
    statusText: object.kind === 'RuleSet' || object.kind === 'CRS' ? 'Present' : 'Ready',
    detail: detailFor(object),
    object,
  };
}

function detailFor(object: IndexedObject): string {
  if (object.kind === 'CRS') {
    const paranoia = object.spec.paranoia ?? 1;
    const detection = object.spec.detectionParanoia ?? paranoia;
    const threshold = object.spec.inboundAnomalyThreshold;
    const thresholdText = threshold === undefined ? '' : `, inbound threshold ${String(threshold)}`;
    return `paranoia ${String(paranoia)}, detection ${String(detection)}${thresholdText}`;
  }
  if (object.kind === 'Include') {
    return stringField(object.spec.virtualPath) || configMapText(object.spec.configMapRef);
  }
  if (object.kind === 'Exclusion') {
    const rules = object.spec.rules;
    const record = rules && typeof rules === 'object' ? (rules as Record<string, unknown>) : {};
    const ids = Array.isArray(record.ids) ? record.ids.join(', ') : '';
    const tags = Array.isArray(record.tags) ? record.tags.join(', ') : '';
    return ids ? `rules ${ids}` : tags ? `tags ${tags}` : '';
  }
  if (object.kind === 'CrowdSecCollection') {
    return crowdSecDetail(object.spec);
  }
  if (object.kind === 'SecRule' || object.kind === 'SecAction') {
    const metadata =
      object.spec.metadata && typeof object.spec.metadata === 'object'
        ? (object.spec.metadata as Record<string, unknown>)
        : {};
    const id = metadata.id ?? '';
    const phase = metadata.phase ?? '';
    const message = typeof metadata.message === 'string' ? metadata.message : '';
    return [`id ${String(id)}`, `phase ${String(phase)}`, message].filter(Boolean).join(', ');
  }
  const refs = objectRefs(object.spec.ruleRefs);
  return `${refs.length} reference${refs.length === 1 ? '' : 's'}`;
}

function stringField(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function configMapText(value: unknown): string {
  if (!value || typeof value !== 'object') {
    return '';
  }
  const record = value as Record<string, unknown>;
  return `ConfigMap ${String(record.name ?? '')}/${String(record.key ?? '')}`;
}
