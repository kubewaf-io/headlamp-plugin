/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/**
 * Parser for the JSON block summary kubeWAF logs from the data plane.
 * Schema v2 is one or more JSON objects. Coraza keeps 280 bytes of msg, so
 * a block is often several objects that share a part number. internal/blocklog.Join
 * concatenates those parts. matches is a url-encoded list of id/severity:variable records.
 */

export interface RuleHit {
  id: string;
  msg?: string;
  variable?: string;
  severity?: string;
  paranoia?: string;
  value?: string;
  disruptive?: boolean;
}

export interface BlockSummary {
  schema?: string;
  event: string;
  action: string;
  policy: string;
  policyKind: string;
  route: string;
  host: string;
  method: string;
  path: string;
  clientIp: string;
  score: string;
  threshold: string;
  paranoia: string;
  requestId: string;
  matches: string;
  matchesTruncated: string;
  rules: RuleHit[];
}

export interface ParsedBlock {
  timestamp?: string;
  summary: BlockSummary;
}

export interface LogRow {
  key: string;
  timestamp?: string;
  ruleId: string;
  message: string;
  method: string;
  uri: string;
  variable: string;
  value?: string;
  severity: string;
  host: string;
  clientIp: string;
  policy: string;
  action: string;
  event: string;
  summary: BlockSummary;
}

interface RawPart {
  schema?: string;
  part?: number;
  event?: string;
  action?: string;
  policy?: string;
  policy_kind?: string;
  route?: string;
  host?: string;
  method?: string;
  path?: string;
  client_ip?: string;
  score?: string;
  threshold?: string;
  paranoia?: string;
  request_id?: string;
  matches?: string;
  matches_truncated?: string;
  rules?: RuleHit[];
}

const TIMESTAMP = /(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)/;

/** Composer 0.18 writes each SecAuditLogType envoy record as `waf-audit {json}`. */
const WAF_AUDIT_LINE = /\bwaf-audit\s+\{/;

export function queryUnescape(value: string): string {
  return decodeURIComponent(value.replace(/\+/g, ' '));
}

export function decodeMatches(encoded: string): RuleHit[] {
  if (!encoded || encoded === '.') {
    return [];
  }
  const raw = queryUnescape(encoded).replace(/^\./, '');
  if (!raw) {
    return [];
  }
  const seen = new Set<string>();
  const hits: RuleHit[] = [];
  for (const record of raw.split('~')) {
    const hit = parseMatchRecord(record);
    if (!hit || (hit.variable ?? '').startsWith('TX:')) {
      continue;
    }
    const key = `${hit.id}\u0000${hit.variable ?? ''}\u0000${hit.value ?? ''}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    hits.push(hit);
  }
  return hits;
}

function parseMatchRecord(record: string): RuleHit | undefined {
  const colon = record.indexOf(':');
  if (colon <= 0) {
    return undefined;
  }
  const idPart = record.slice(0, colon);
  const rest = record.slice(colon + 1);
  const slash = idPart.indexOf('/');
  if (slash <= 0 || !rest) {
    return undefined;
  }
  const id = idPart.slice(0, slash);
  const severity = idPart.slice(slash + 1);
  if (!/^[0-9]+$/.test(id)) {
    return undefined;
  }
  const equals = rest.indexOf('=');
  const variable = equals === -1 ? rest : rest.slice(0, equals);
  if (!variable) {
    return undefined;
  }
  const hit: RuleHit = { id, severity, variable };
  if (equals !== -1) {
    hit.value = rest.slice(equals + 1);
  }
  return hit;
}

export function joinParts(parts: RawPart[]): BlockSummary {
  const ordered = [...parts].sort((left, right) => (left.part ?? 0) - (right.part ?? 0));
  const summary: BlockSummary = {
    event: '',
    action: '',
    policy: '',
    policyKind: '',
    route: '',
    host: '',
    method: '',
    path: '',
    clientIp: '',
    score: '',
    threshold: '',
    paranoia: '',
    requestId: '',
    matches: '',
    matchesTruncated: '',
    rules: [],
  };
  for (const part of ordered) {
    summary.schema = part.schema || summary.schema;
    summary.event = part.event || summary.event;
    summary.action = part.action || summary.action;
    summary.policyKind = part.policy_kind || summary.policyKind;
    summary.score = part.score || summary.score;
    summary.threshold = part.threshold || summary.threshold;
    summary.paranoia = part.paranoia || summary.paranoia;
    summary.matchesTruncated = part.matches_truncated || summary.matchesTruncated;
    summary.policy += part.policy ?? '';
    summary.route += part.route ?? '';
    summary.host += part.host ?? '';
    summary.method += part.method ?? '';
    summary.path += part.path ?? '';
    summary.clientIp += part.client_ip ?? '';
    summary.requestId += part.request_id ?? '';
    summary.matches += part.matches ?? '';
    if (part.rules && part.rules.length > 0 && summary.rules.length === 0) {
      summary.rules = part.rules;
    }
  }
  if (!summary.schema) {
    summary.schema = 'v2';
  }
  if (summary.rules.length === 0 && summary.matches) {
    summary.rules = decodeMatches(summary.matches);
  }
  return summary;
}

export function parseSummary(value: RawPart): BlockSummary {
  const summary = joinParts([value]);
  if (!value.schema) {
    summary.schema = 'v1';
  }
  return summary;
}

export function extractJsonObjects(line: string): { timestamp?: string; value: RawPart }[] {
  const timestamp = line.match(TIMESTAMP)?.[1];
  const found: { timestamp?: string; value: RawPart }[] = [];
  let index = 0;
  while (index < line.length) {
    const start = line.indexOf('{', index);
    if (start < 0) {
      break;
    }
    const end = jsonEnd(line, start);
    if (end < 0) {
      break;
    }
    try {
      const value = JSON.parse(line.slice(start, end)) as RawPart;
      if (value && typeof value === 'object') {
        found.push({ timestamp, value });
      }
    } catch {
      // Not a kubeWAF object. Keep scanning.
    }
    index = Math.max(end, start + 1);
  }
  return found;
}

function jsonEnd(text: string, start: number): number {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < text.length; index += 1) {
    const char = text[index];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (char === '"') {
        inString = false;
      }
      continue;
    }
    if (char === '"') {
      inString = true;
    } else if (char === '{') {
      depth += 1;
    } else if (char === '}') {
      depth -= 1;
      if (depth === 0) {
        return index + 1;
      }
    }
  }
  return -1;
}

function isBlockEvent(value: RawPart): boolean {
  return value.event === 'kubewaf.block' || value.event === 'kubewaf.detect';
}

function isPartFragment(value: RawPart): boolean {
  return typeof value.part === 'number' && !value.event;
}

/** True for a composer waf-audit record. Those lines are not block summaries. */
export function isWafAuditLine(line: string): boolean {
  return WAF_AUDIT_LINE.test(line);
}

/** Block summaries and waf-audit records. Other Envoy lines are noise. */
export function isKubeWafLogLine(line: string): boolean {
  return line.includes('kubewaf.') || isWafAuditLine(line);
}

/**
 * Group a pod log into block summaries. A core line starts a block.
 * Following part fragments belong to it until the next core line.
 * waf-audit records are skipped so they cannot start or extend a block.
 */
export function parseLogText(text: string): ParsedBlock[] {
  const lines = text.split(/\r?\n/);
  const blocks: { timestamp?: string; parts: RawPart[] }[] = [];
  let current: { timestamp?: string; parts: RawPart[] } | undefined;
  for (const line of lines) {
    if (isWafAuditLine(line)) {
      continue;
    }
    for (const item of extractJsonObjects(line)) {
      if (isBlockEvent(item.value)) {
        current = { timestamp: item.timestamp, parts: [item.value] };
        blocks.push(current);
        continue;
      }
      if (current && isPartFragment(item.value)) {
        current.parts.push(item.value);
        if (!current.timestamp && item.timestamp) {
          current.timestamp = item.timestamp;
        }
      }
    }
  }
  return blocks.map(block => ({
    timestamp: block.timestamp,
    summary: joinParts(block.parts),
  }));
}

export function logRows(blocks: ParsedBlock[]): LogRow[] {
  const rows: LogRow[] = [];
  blocks.forEach((block, blockIndex) => {
    const summary = block.summary;
    const rules = summary.rules.length > 0 ? summary.rules : [undefined];
    rules.forEach((rule, ruleIndex) => {
      const ruleId = rule?.id ?? '';
      const variable = rule?.variable ?? '';
      rows.push({
        key: `${summary.requestId || blockIndex}:${ruleId}:${variable}:${ruleIndex}`,
        timestamp: block.timestamp,
        ruleId,
        message: ruleMessage(rule, summary),
        method: summary.method,
        uri: summary.path,
        variable,
        value: rule?.value,
        severity: rule?.severity ?? '',
        host: summary.host,
        clientIp: summary.clientIp,
        policy: summary.policy,
        action: summary.action,
        event: summary.event,
        summary,
      });
    });
  });
  return rows;
}

function ruleMessage(rule: RuleHit | undefined, summary: BlockSummary): string {
  if (rule?.msg) {
    return rule.msg;
  }
  if (rule?.severity) {
    return rule.severity;
  }
  if (summary.event) {
    return summary.event;
  }
  return '';
}

export function matchesScope(
  summary: BlockSummary,
  scope: { policyRef: string; routes: string[]; gateways: string[] }
): boolean {
  const policyName = scope.policyRef.slice(scope.policyRef.indexOf('/') + 1);
  if (summary.policy) {
    return summary.policy === scope.policyRef || summary.policy === policyName;
  }
  if (!summary.route) {
    return true;
  }
  return (
    scope.routes.some(route => summary.route.includes(route)) ||
    scope.gateways.some(gateway => summary.route.includes(gateway))
  );
}

export function policyParts(policy: string): { namespace: string; name: string } {
  const slash = policy.indexOf('/');
  if (slash <= 0) {
    return { namespace: '', name: policy };
  }
  return { namespace: policy.slice(0, slash), name: policy.slice(slash + 1) };
}
