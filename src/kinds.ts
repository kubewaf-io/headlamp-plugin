/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/** API groups published by the kubeWAF operator. */
export const WAF_GROUP = 'waf.kubewaf.io';
export const SECLANG_GROUP = 'seclang.kubewaf.io';
export const API_VERSION = 'v1alpha1';

export interface KindInfo {
  /** Stable id used for routes and sidebar entries. */
  id: string;
  kind: string;
  plural: string;
  group: string;
  crdName: string;
  title: string;
  listRoute: string;
  detailRoute: string;
  /** Kinds that publish status.conditions. */
  hasStatus: boolean;
}

function kind(
  id: string,
  kindName: string,
  plural: string,
  group: string,
  title: string,
  hasStatus: boolean
): KindInfo {
  return {
    id,
    kind: kindName,
    plural,
    group,
    crdName: `${plural}.${group}`,
    title,
    listRoute: `kubewaf-${id}`,
    detailRoute: `kubewaf-${id}-detail`,
    hasStatus,
  };
}

/** Every namespaced kind in the operator CRDs, in sidebar order. */
export const KINDS: KindInfo[] = [
  kind('wafpolicies', 'WAFPolicy', 'wafpolicies', WAF_GROUP, 'WAFPolicies', true),
  kind('rulesets', 'RuleSet', 'rulesets', WAF_GROUP, 'RuleSets', false),
  kind('crs', 'CRS', 'crs', WAF_GROUP, 'CRS', false),
  kind('includes', 'Include', 'includes', WAF_GROUP, 'Includes', true),
  kind('exclusions', 'Exclusion', 'exclusions', WAF_GROUP, 'Exclusions', true),
  kind(
    'crowdseccollections',
    'CrowdSecCollection',
    'crowdseccollections',
    WAF_GROUP,
    'CrowdSecCollections',
    true
  ),
  kind('secrules', 'SecRule', 'secrules', SECLANG_GROUP, 'SecRules', true),
  kind('secactions', 'SecAction', 'secactions', SECLANG_GROUP, 'SecActions', true),
];

export function kindById(id: string): KindInfo {
  const found = KINDS.find(item => item.id === id);
  if (!found) {
    throw new Error(`unknown kubeWAF kind ${id}`);
  }
  return found;
}

export function kindByName(name: string): KindInfo | undefined {
  return KINDS.find(item => item.kind === name);
}

export function apiVersionFor(group: string): string {
  return `${group}/${API_VERSION}`;
}

/** Route name for a detail page. Unknown kinds have no in-plugin page. */
export function detailRouteForKind(kindName: string): string | undefined {
  return kindByName(kindName)?.detailRoute;
}
