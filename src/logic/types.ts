/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { ObjectRef, RuleSelector } from './objects';

/** One exact path, prefix, or regex. Each path sets exactly one of those fields. */
export interface ExclusionPath {
  exact?: string;
  prefix?: string;
  regex?: string;
}

/** Paths and methods that narrow where a match applies. */
export interface ExclusionMatch {
  paths?: ExclusionPath[];
  methods?: string[];
}

/**
 * Skips request body inspection for one match.
 * reason is required (1–512 characters). match must name at least one path or method.
 */
export interface RequestBodyAccessException {
  reason: string;
  match: ExclusionMatch;
}

/** WAFPolicy.spec from waf.kubewaf.io/v1alpha1. */
export interface WAFPolicySpec {
  targetRefs?: ObjectRef[];
  mode?: string;
  inspection?: string;
  /** Defaults to true when unset. */
  requestBodyAccess?: boolean;
  /** Optional, at most 16 items. Applies while requestBodyAccess is true. */
  requestBodyAccessExceptions?: RequestBodyAccessException[];
  /** Defaults to false when unset. */
  responseBodyAccess?: boolean;
  customRules?: RuleSelector[];
  ruleSetRefs?: ObjectRef[];
  moduleName?: string;
  logging?: Record<string, unknown>;
  rateLimit?: unknown[];
}
