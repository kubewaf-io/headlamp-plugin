/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { WAF_GROUP } from '../kinds';
import { AllowedNamespaces, NamespaceInfo, namespaceMayUse } from './access';
import { findCondition } from './conditions';
import {
  asRecord,
  asString,
  asStringArray,
  conditionsFromStatus,
  IndexedObject,
  objectKey,
  objectRefs,
  specOf,
} from './objects';
import { selectorMatches } from './selector';

/**
 * A rule is one top-level appsec-rules[].rules item (one Convert call; nested
 * and/or children are part of that item) or one non-empty seclang_rules line.
 * seclang_rules lives on each AppSec document. A string array at
 * spec.seclang_rules is counted too when a document puts it there; the CRD
 * on cursor/crowdsec-collection-6c9c does not.
 */
export function crowdSecRuleCount(spec: Record<string, unknown>): number {
  let count = asStringArray(spec.seclang_rules).filter(line => line.trim() !== '').length;
  for (const doc of asRecordList(spec['appsec-rules'])) {
    count += Array.isArray(doc.rules) ? doc.rules.length : 0;
    count += asStringArray(doc.seclang_rules).filter(line => line.trim() !== '').length;
  }
  return count;
}

export interface AppSecDataView {
  destFile: string;
  type: string;
  sourceURL: string;
  ttl: string;
}

export interface AppSecRuleView {
  name: string;
  description: string;
  severity: string;
  rules: string[];
  secLang: string[];
  files: string[];
  labels: [string, string][];
  data: AppSecDataView[];
}

export function appSecRuleViews(spec: Record<string, unknown>): AppSecRuleView[] {
  return asRecordList(spec['appsec-rules']).map(doc => ({
    name: asString(doc.name),
    description: asString(doc.description),
    severity: asString(doc.severity),
    rules: asRecordList(doc.rules).map(describeRuleItem),
    secLang: asStringArray(doc.seclang_rules).filter(line => line.trim() !== ''),
    files: asStringArray(doc.seclang_files_rules),
    labels: labelPairs(doc.labels),
    data: dataViews(doc.data),
  }));
}

export function collectionLabels(spec: Record<string, unknown>): [string, string][] {
  return labelPairs(spec.labels);
}

export function collectionSecLang(spec: Record<string, unknown>): string[] {
  return asStringArray(spec.seclang_rules).filter(line => line.trim() !== '');
}

export function collectionData(spec: Record<string, unknown>): AppSecDataView[] {
  return dataViews(spec.data);
}

export function hubListSummary(spec: Record<string, unknown>): string {
  const keys = [
    'parsers',
    'scenarios',
    'postoverflows',
    'collections',
    'contexts',
    'appsec-configs',
  ];
  return keys
    .flatMap(key => {
      const value = spec[key];
      return Array.isArray(value) && value.length > 0 ? [`${key} ${value.length}`] : [];
    })
    .join(', ');
}

export function translatedRuleIds(status: Record<string, unknown>): number[] {
  const value = status.ruleIDs;
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is number => typeof item === 'number' && Number.isFinite(item));
}

export function secLangText(status: Record<string, unknown>): string {
  return asString(status.secLang);
}

export interface ResolvedCrowdSecRef {
  namespace: string;
  name: string;
  via: string;
  status: 'ok' | 'error';
  statusText:
    | 'Ready'
    | 'NotReady'
    | 'NotFound'
    | 'RefNotPermitted'
    | 'SelectorEmpty'
    | 'InvalidRef';
  detail: string;
}

/**
 * Direct CrowdSecCollection refs on one RuleSet. Each ref is judged on its
 * own: missing, not permitted by the target's allowedNamespaces, or not Ready.
 * The operator writes those reasons on the WAFPolicy. A RuleSet has no status
 * subresource on cursor/crowdsec-collection-6c9c.
 */
export function resolveCrowdSecRefs(
  referrerNamespace: string,
  ruleRefs: unknown,
  index: Map<string, IndexedObject>,
  namespaces: NamespaceInfo[]
): ResolvedCrowdSecRef[] {
  const rows: ResolvedCrowdSecRef[] = [];
  for (const ref of objectRefs(ruleRefs)) {
    if (ref.kind !== 'CrowdSecCollection') {
      continue;
    }
    if (ref.group && ref.group !== WAF_GROUP) {
      rows.push({
        namespace: ref.namespace || referrerNamespace,
        name: ref.name || '(invalid)',
        via: 'name',
        status: 'error',
        statusText: 'InvalidRef',
        detail: `group ${ref.group} does not match kind CrowdSecCollection`,
      });
      continue;
    }
    const named = Boolean(ref.name);
    const selected = Boolean(ref.selector);
    if (named === selected) {
      rows.push({
        namespace: ref.namespace || referrerNamespace,
        name: ref.name || '(invalid)',
        via: 'name',
        status: 'error',
        statusText: 'InvalidRef',
        detail: 'set exactly one of name or selector',
      });
      continue;
    }
    if (selected) {
      if (ref.namespace) {
        rows.push({
          namespace: ref.namespace,
          name: '(selector)',
          via: 'selector',
          status: 'error',
          statusText: 'InvalidRef',
          detail: 'a selector cannot set namespace',
        });
        continue;
      }
      const matches = [...index.values()]
        .filter(
          item =>
            item.kind === 'CrowdSecCollection' &&
            item.namespace === referrerNamespace &&
            selectorMatches(ref.selector, item.labels)
        )
        .sort((left, right) => left.name.localeCompare(right.name));
      if (matches.length === 0) {
        rows.push({
          namespace: referrerNamespace,
          name: '(no match)',
          via: 'selector',
          status: 'error',
          statusText: 'SelectorEmpty',
          detail: 'The selector matched no CrowdSecCollection',
        });
        continue;
      }
      for (const item of matches) {
        rows.push(judgeCrowdSec(item, referrerNamespace, 'selector', namespaces));
      }
      continue;
    }
    const namespace = ref.namespace || referrerNamespace;
    const object = index.get(objectKey('CrowdSecCollection', namespace, ref.name ?? ''));
    if (!object) {
      rows.push({
        namespace,
        name: ref.name ?? '',
        via: 'name',
        status: 'error',
        statusText: 'NotFound',
        detail: `CrowdSecCollection ${namespace}/${ref.name ?? ''} was not found`,
      });
      continue;
    }
    rows.push(judgeCrowdSec(object, referrerNamespace, 'name', namespaces));
  }
  return rows;
}

/**
 * Optional RuleSet status lists. The operator branch does not write them.
 * Accepted keys are missingRefs, notPermittedRefs, and unresolvedRefs.
 * Items need kind CrowdSecCollection.
 */
export function statusCrowdSecProblems(status: Record<string, unknown>): ResolvedCrowdSecRef[] {
  const rows: ResolvedCrowdSecRef[] = [];
  rows.push(...statusList(status.missingRefs, 'NotFound', 'status.missingRefs'));
  rows.push(...statusList(status.notPermittedRefs, 'RefNotPermitted', 'status.notPermittedRefs'));
  rows.push(...statusList(status.unresolvedRefs, '', 'status.unresolvedRefs'));
  return rows;
}

export function mergeCrowdSecRefs(
  computed: ResolvedCrowdSecRef[],
  reported: ResolvedCrowdSecRef[]
): ResolvedCrowdSecRef[] {
  const rows = [...computed];
  for (const row of reported) {
    const known = rows.some(item => item.namespace === row.namespace && item.name === row.name);
    if (!known) {
      rows.push(row);
    }
  }
  return rows;
}

export interface CollectionUse {
  namespace: string;
  name: string;
  via: string;
}

/** RuleSets whose ruleRefs name this collection, or select its labels. */
export function ruleSetsReferencing(
  namespace: string,
  name: string,
  labels: Record<string, string>,
  index: Map<string, IndexedObject>
): CollectionUse[] {
  const found = new Map<string, CollectionUse>();
  for (const item of index.values()) {
    if (item.kind !== 'RuleSet') {
      continue;
    }
    for (const ref of objectRefs(item.spec.ruleRefs)) {
      if (ref.kind !== 'CrowdSecCollection') {
        continue;
      }
      const key = `${item.namespace}/${item.name}`;
      if (ref.name) {
        const targetNamespace = ref.namespace || item.namespace;
        if (targetNamespace === namespace && ref.name === name) {
          found.set(key, { namespace: item.namespace, name: item.name, via: 'name' });
        }
        continue;
      }
      if (
        ref.selector &&
        !ref.namespace &&
        item.namespace === namespace &&
        selectorMatches(ref.selector, labels)
      ) {
        if (!found.has(key)) {
          found.set(key, { namespace: item.namespace, name: item.name, via: 'selector' });
        }
      }
    }
  }
  return [...found.values()].sort(
    (left, right) =>
      left.namespace.localeCompare(right.namespace) || left.name.localeCompare(right.name)
  );
}

export function crowdSecDetail(spec: Record<string, unknown>): string {
  const count = crowdSecRuleCount(spec);
  const parts = [
    count === 1 ? '1 rule' : `${count} rules`,
    asString(spec.name),
    asString(spec.author),
  ].filter(Boolean);
  return parts.join(' · ');
}

function judgeCrowdSec(
  object: IndexedObject,
  referrerNamespace: string,
  via: string,
  namespaces: NamespaceInfo[]
): ResolvedCrowdSecRef {
  const consumer = namespaces.find(item => item.name === referrerNamespace) ?? {
    name: referrerNamespace,
  };
  const permitted = namespaceMayUse(
    allowedOf(object.spec.allowedNamespaces),
    object.namespace,
    consumer
  );
  if (!permitted) {
    return {
      namespace: object.namespace,
      name: object.name,
      via,
      status: 'error',
      statusText: 'RefNotPermitted',
      detail: `CrowdSecCollection ${object.namespace}/${object.name} is not permitted from namespace ${referrerNamespace}`,
    };
  }
  const ready = findCondition(conditionsFromStatus(object.status), 'Ready');
  if (!ready || ready.status !== 'True') {
    return {
      namespace: object.namespace,
      name: object.name,
      via,
      status: 'error',
      statusText: 'NotReady',
      detail:
        ready?.message || `CrowdSecCollection ${object.namespace}/${object.name} is not Ready`,
    };
  }
  return {
    namespace: object.namespace,
    name: object.name,
    via,
    status: 'ok',
    statusText: 'Ready',
    detail: crowdSecDetail(specOf(object)),
  };
}

function allowedOf(value: unknown): AllowedNamespaces {
  const record = asRecord(value);
  if (!record) {
    return {};
  }
  const from = record.from;
  return {
    from: from === 'All' || from === 'Selector' || from === 'Same' ? from : '',
    selector: asRecord(record.selector) as AllowedNamespaces['selector'],
  };
}

function statusList(
  value: unknown,
  fallback: ResolvedCrowdSecRef['statusText'] | '',
  via: string
): ResolvedCrowdSecRef[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const rows: ResolvedCrowdSecRef[] = [];
  for (const item of value) {
    const record = asRecord(item);
    if (!record) {
      continue;
    }
    const kind = asString(record.kind);
    if (kind !== 'CrowdSecCollection') {
      continue;
    }
    const reason = asString(record.reason);
    const statusText = statusTextOf(reason, fallback);
    rows.push({
      namespace: asString(record.namespace),
      name: asString(record.name) || '(unnamed)',
      via,
      status: 'error',
      statusText,
      detail: asString(record.message) || asString(record.detail) || reason || statusText,
    });
  }
  return rows;
}

function statusTextOf(
  reason: string,
  fallback: ResolvedCrowdSecRef['statusText'] | ''
): ResolvedCrowdSecRef['statusText'] {
  if (
    reason === 'NotFound' ||
    reason === 'NotReady' ||
    reason === 'RefNotPermitted' ||
    reason === 'SelectorEmpty' ||
    reason === 'InvalidRef'
  ) {
    return reason;
  }
  if (fallback) {
    return fallback;
  }
  return 'InvalidRef';
}

function asRecordList(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.flatMap(item => {
    const record = asRecord(item);
    return record ? [record] : [];
  });
}

function describeRuleItem(rule: Record<string, unknown>): string {
  const zones = asStringArray(rule.zones).join(', ');
  const match = asRecord(rule.match);
  const type = asString(match?.type);
  const value = asString(match?.value);
  const and = Array.isArray(rule.and) ? rule.and.length : 0;
  const or = Array.isArray(rule.or) ? rule.or.length : 0;
  const parts = [
    asString(rule.name),
    zones && `zones ${zones}`,
    type && `match ${type}${value ? ` ${value}` : ''}`,
    and > 0 ? `and ${and}` : '',
    or > 0 ? `or ${or}` : '',
    asString(rule.body_type) && `body ${asString(rule.body_type)}`,
  ].filter(Boolean);
  return parts.join(', ') || 'rule';
}

function labelPairs(value: unknown): [string, string][] {
  const record = asRecord(value);
  if (!record) {
    return [];
  }
  const pairs: [string, string][] = [];
  for (const [key, item] of Object.entries(record)) {
    if (typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean') {
      pairs.push([key, String(item)]);
      continue;
    }
    if (Array.isArray(item)) {
      pairs.push([key, item.map(entry => String(entry)).join(', ')]);
    }
  }
  return pairs;
}

function dataViews(value: unknown): AppSecDataView[] {
  return asRecordList(value).map(item => ({
    destFile: asString(item.dest_file) || asString(item.destFile),
    type: asString(item.type),
    sourceURL: asString(item.source_url) || asString(item.sourceURL),
    ttl: asString(item.ttl),
  }));
}
