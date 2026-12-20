/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { asRecord, asString, asStringArray } from './objects';
import { ExclusionMatch, ExclusionPath, RequestBodyAccessException } from './types';

/** Compiler rule ids for request body access exceptions start at 988000. */
export const REQUEST_BODY_EXCEPTION_RULE_BASE = 988000;

/** CRD cap on spec.requestBodyAccessExceptions. */
export const REQUEST_BODY_EXCEPTION_MAX = 16;

export interface RequestBodyExceptionView {
  index: number;
  reason: string;
  paths: string[];
  methods: string[];
  ruleId: number;
  match: ExclusionMatch;
}

/** requestBodyAccess defaults to true when the field is unset. */
export function requestBodyAccessEnabled(spec: Record<string, unknown>): boolean {
  return spec.requestBodyAccess !== false;
}

export function parseExclusionPath(value: unknown): ExclusionPath | undefined {
  const record = asRecord(value);
  if (!record) {
    return undefined;
  }
  const path: ExclusionPath = {};
  const exact = asString(record.exact);
  const prefix = asString(record.prefix);
  const regex = asString(record.regex);
  if (exact) {
    path.exact = exact;
  }
  if (prefix) {
    path.prefix = prefix;
  }
  if (regex) {
    path.regex = regex;
  }
  if (!path.exact && !path.prefix && !path.regex) {
    return undefined;
  }
  return path;
}

export function parseExclusionMatch(value: unknown): ExclusionMatch {
  const record = asRecord(value) ?? {};
  const paths = Array.isArray(record.paths)
    ? record.paths.map(parseExclusionPath).filter((item): item is ExclusionPath => Boolean(item))
    : [];
  const methods = asStringArray(record.methods).filter(item => item.trim() !== '');
  const match: ExclusionMatch = {};
  if (paths.length > 0) {
    match.paths = paths;
  }
  if (methods.length > 0) {
    match.methods = methods;
  }
  return match;
}

export function parseRequestBodyAccessException(
  value: unknown
): RequestBodyAccessException | undefined {
  const record = asRecord(value);
  if (!record) {
    return undefined;
  }
  return {
    reason: asString(record.reason),
    match: parseExclusionMatch(record.match),
  };
}

export function parseRequestBodyAccessExceptions(
  spec: Record<string, unknown>
): RequestBodyAccessException[] {
  if (!Array.isArray(spec.requestBodyAccessExceptions)) {
    return [];
  }
  return spec.requestBodyAccessExceptions
    .map(parseRequestBodyAccessException)
    .filter((item): item is RequestBodyAccessException => Boolean(item));
}

export function pathLabel(path: ExclusionPath): string {
  if (path.exact) {
    return `exact ${path.exact}`;
  }
  if (path.prefix) {
    return `prefix ${path.prefix}`;
  }
  if (path.regex) {
    return `regex ${path.regex}`;
  }
  return '';
}

export function requestBodyExceptionViews(
  spec: Record<string, unknown>
): RequestBodyExceptionView[] {
  return parseRequestBodyAccessExceptions(spec).map((item, index) => ({
    index,
    reason: item.reason,
    paths: (item.match.paths ?? []).map(pathLabel).filter(Boolean),
    methods: item.match.methods ?? [],
    ruleId: REQUEST_BODY_EXCEPTION_RULE_BASE + index,
    match: item.match,
  }));
}

export function requestBodyExceptionSummary(spec: Record<string, unknown>): string {
  const count = parseRequestBodyAccessExceptions(spec).length;
  if (count === 0) {
    return '';
  }
  const noun = count === 1 ? 'exception' : 'exceptions';
  if (!requestBodyAccessEnabled(spec)) {
    return `${count} body ${noun}, no-op`;
  }
  return `${count} body ${noun}`;
}

const EXCEPTION_REASON = /^request body access exception (\d+) disables request body\b/;

export function isRequestBodyExceptionReason(reason: string): boolean {
  return EXCEPTION_REASON.test(reason);
}

export function requestBodyExceptionIndex(reason: string): number | undefined {
  const match = EXCEPTION_REASON.exec(reason);
  if (!match) {
    return undefined;
  }
  const index = Number(match[1]);
  return Number.isInteger(index) ? index : undefined;
}

export function requestBodyExceptionCapped(reason: string): boolean {
  return isRequestBodyExceptionReason(reason) && /,\s*capped to \d+$/.test(reason);
}
