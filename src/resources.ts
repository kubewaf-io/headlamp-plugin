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
import { apiVersionFor, KindInfo, KINDS, SECLANG_GROUP, WAF_GROUP } from './kinds';

const KubeObject = K8s.cluster.KubeObject;

export class WAFPolicy extends KubeObject {
  static kind = 'WAFPolicy';
  static apiName = 'wafpolicies';
  static apiVersion = apiVersionFor(WAF_GROUP);
  static isNamespaced = true;
  static get detailsRoute() {
    return 'kubewaf-wafpolicies-detail';
  }
}

export class RuleSet extends KubeObject {
  static kind = 'RuleSet';
  static apiName = 'rulesets';
  static apiVersion = apiVersionFor(WAF_GROUP);
  static isNamespaced = true;
  static get detailsRoute() {
    return 'kubewaf-rulesets-detail';
  }
}

export class CRS extends KubeObject {
  static kind = 'CRS';
  static apiName = 'crs';
  static apiVersion = apiVersionFor(WAF_GROUP);
  static isNamespaced = true;
  static get detailsRoute() {
    return 'kubewaf-crs-detail';
  }
}

export class Include extends KubeObject {
  static kind = 'Include';
  static apiName = 'includes';
  static apiVersion = apiVersionFor(WAF_GROUP);
  static isNamespaced = true;
  static get detailsRoute() {
    return 'kubewaf-includes-detail';
  }
}

export class Exclusion extends KubeObject {
  static kind = 'Exclusion';
  static apiName = 'exclusions';
  static apiVersion = apiVersionFor(WAF_GROUP);
  static isNamespaced = true;
  static get detailsRoute() {
    return 'kubewaf-exclusions-detail';
  }
}

export class CrowdSecCollection extends KubeObject {
  static kind = 'CrowdSecCollection';
  static apiName = 'crowdseccollections';
  static apiVersion = apiVersionFor(WAF_GROUP);
  static isNamespaced = true;
  static get detailsRoute() {
    return 'kubewaf-crowdseccollections-detail';
  }
}

export class SecRule extends KubeObject {
  static kind = 'SecRule';
  static apiName = 'secrules';
  static apiVersion = apiVersionFor(SECLANG_GROUP);
  static isNamespaced = true;
  static get detailsRoute() {
    return 'kubewaf-secrules-detail';
  }
}

export class SecAction extends KubeObject {
  static kind = 'SecAction';
  static apiName = 'secactions';
  static apiVersion = apiVersionFor(SECLANG_GROUP);
  static isNamespaced = true;
  static get detailsRoute() {
    return 'kubewaf-secactions-detail';
  }
}

export const RESOURCE_CLASSES = {
  wafpolicies: WAFPolicy,
  rulesets: RuleSet,
  crs: CRS,
  includes: Include,
  exclusions: Exclusion,
  crowdseccollections: CrowdSecCollection,
  secrules: SecRule,
  secactions: SecAction,
} as const;

export type KindId = keyof typeof RESOURCE_CLASSES;

export function resourceClassFor(kind: KindInfo) {
  return RESOURCE_CLASSES[kind.id as KindId];
}

export function allResourceClasses() {
  return KINDS.map(item => resourceClassFor(item));
}
