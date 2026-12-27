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

/** Coraza audit engine. Off is the default and emits no SecAudit* directives. */
export type AuditEngine = 'Off' | 'RelevantOnly' | 'On';

/**
 * Coraza audit records for one WAFPolicy.
 * RelevantOnly and On need composer 0.18 or newer.
 */
export interface AuditSpec {
  /** Defaults to Off when unset. */
  engine?: AuditEngine | string;
  /**
   * SecAuditLogParts. Allowed letters are A, H, K, and Z (1–16 chars).
   * Unset leaves @coraza.conf's SecAuditLogParts in place.
   */
  parts?: string;
}

/** Per-policy log knob: debug level, matched values, and optional audit records. */
export interface LoggingSpec {
  /** Defaults to Normal when unset. */
  level?: string;
  matchedValues?: boolean;
  audit?: AuditSpec;
}

/**
 * Composer filter metrics and matched-rule metadata.
 * Both fields default false and are omitted from the filter JSON when unset.
 * True needs composer 0.18 or newer.
 */
export interface MetricsSpec {
  ruleMatches?: boolean;
  matchedRulesMetadata?: boolean;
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
  logging?: LoggingSpec;
  metrics?: MetricsSpec;
  rateLimit?: unknown[];
}
