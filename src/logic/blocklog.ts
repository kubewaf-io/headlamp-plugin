/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { crsRuleMessage } from './crsMessages';

/**
 * Parser for the JSON block summary kubeWAF logs from the data plane.
 * Schema v2 is one or more JSON objects. Coraza keeps 280 bytes of msg, so
 * a block is often several objects that share a part number. internal/blocklog.Join
 * concatenates those parts. matches is a url-encoded list of id/severity:variable records.
 * kubeWAF appends to matches with SecRuleUpdateActionById, so a chain starter
 * can appear even when the rest of the chain never fired. Coraza warning lines
 * for the same request identify the rules that actually logged.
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

export interface AnomalyScores {
  pl1?: string;
  pl2?: string;
  pl3?: string;
  pl4?: string;
}

export interface AttackFamilies {
  sqli?: string;
  xss?: string;
  rfi?: string;
  lfi?: string;
  rce?: string;
  php?: string;
  protocol?: string;
  session?: string;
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
  scores?: AnomalyScores;
  families?: AttackFamilies;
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
  scores?: AnomalyScores;
  families?: AttackFamilies;
  rules?: RuleHit[];
}

const TIMESTAMP = /(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)/;
const ZAP_TS = /"ts"\s*:\s*(\d+(?:\.\d+)?)/;
const PERCENT_ENCODED = /%[0-9A-Fa-f]{2}/;

/** Composer 0.18 writes each SecAuditLogType envoy record as `waf-audit {json}`. */
const WAF_AUDIT_LINE = /\bwaf-audit\s+\{/;

export function queryUnescape(value: string): string {
  return decodeURIComponent(value.replace(/\+/g, ' '));
}

/** Decode a SecLang t:urlEncode field. Leave the original text if it is not encoded. */
export function decodeLogField(value: string): string {
  if (!value || !PERCENT_ENCODED.test(value)) {
    return value;
  }
  try {
    return queryUnescape(value);
  } catch {
    return value;
  }
}

export function decodeMatches(encoded: string): RuleHit[] {
  if (!encoded || encoded === '.') {
    return [];
  }
  let raw: string;
  try {
    raw = queryUnescape(encoded).replace(/^\./, '');
  } catch {
    return [];
  }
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
    if (part.scores) {
      summary.scores = part.scores;
    }
    if (part.families) {
      summary.families = part.families;
    }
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
  summary.host = decodeLogField(summary.host);
  summary.method = decodeLogField(summary.method);
  summary.path = decodeLogField(summary.path);
  summary.clientIp = decodeLogField(summary.clientIp);
  summary.requestId = decodeLogField(summary.requestId);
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

const ENVELOPE_FIELDS = ['msg', 'message', 'log'] as const;
const MAX_UNWRAP_DEPTH = 6;

export function extractJsonObjects(line: string): { timestamp?: string; value: RawPart }[] {
  const timestamp = lineTimestamp(line);
  const found: { timestamp?: string; value: RawPart }[] = [];
  collectJsonObjects(line, timestamp, found, 0);
  return dedupeJsonObjects(found);
}

/** Kubernetes prefixes RFC3339. Composer Zap lines only have a unix `ts`. */
export function lineTimestamp(line: string): string | undefined {
  const iso = line.match(TIMESTAMP)?.[1];
  if (iso) {
    return iso;
  }
  const zap = line.match(ZAP_TS)?.[1];
  if (!zap) {
    return undefined;
  }
  const millis = Number(zap) * 1000;
  if (!Number.isFinite(millis)) {
    return undefined;
  }
  return new Date(millis).toISOString();
}

/**
 * Collect JSON objects from a log line, including Zap/Envoy envelopes whose
 * Coraza text lives in msg/message, and kubeWAF JSON that Coraza wrote with
 * escaped quotes.
 */
function collectJsonObjects(
  text: string,
  timestamp: string | undefined,
  found: { timestamp?: string; value: RawPart }[],
  depth: number
): void {
  if (!text || depth > MAX_UNWRAP_DEPTH) {
    return;
  }
  const scanned = scanJsonObjects(text);
  for (const value of scanned) {
    found.push({ timestamp, value });
    const record = value as RawPart & Record<string, unknown>;
    for (const field of ENVELOPE_FIELDS) {
      const inner = record[field];
      if (typeof inner === 'string' && inner.includes('{')) {
        collectJsonObjects(inner, timestamp, found, depth + 1);
      }
    }
  }
  if (scanned.length === 0 && looksEscapedJson(text)) {
    const unescaped = unescapeJsonEscapes(text);
    if (unescaped !== text) {
      collectJsonObjects(unescaped, timestamp, found, depth + 1);
    }
  }
}

function scanJsonObjects(text: string): RawPart[] {
  const found: RawPart[] = [];
  let index = 0;
  while (index < text.length) {
    const start = text.indexOf('{', index);
    if (start < 0) {
      break;
    }
    const end = jsonEnd(text, start);
    if (end < 0) {
      break;
    }
    try {
      const value = JSON.parse(text.slice(start, end)) as RawPart;
      if (value && typeof value === 'object') {
        found.push(value);
      }
    } catch {
      // Not a JSON object. Keep scanning.
    }
    index = Math.max(end, start + 1);
  }
  return found;
}

function looksEscapedJson(text: string): boolean {
  return text.includes('\\"') || text.includes('{\\');
}

/** Undo one layer of JSON string escaping (`\"`, `\\`, `\uXXXX`). */
function unescapeJsonEscapes(text: string): string {
  return text.replace(/\\(u[0-9a-fA-F]{4}|["\\/bfnrt])/g, (match, seq: string) => {
    if (seq.startsWith('u')) {
      return String.fromCharCode(parseInt(seq.slice(1), 16));
    }
    switch (seq) {
      case '"':
      case '\\':
      case '/':
        return seq;
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      default:
        return match;
    }
  });
}

function dedupeJsonObjects(
  items: { timestamp?: string; value: RawPart }[]
): { timestamp?: string; value: RawPart }[] {
  const seen = new Set<string>();
  const unique: { timestamp?: string; value: RawPart }[] = [];
  for (const item of items) {
    const key = JSON.stringify(item.value);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    unique.push(item);
  }
  return unique;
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
  if (WAF_AUDIT_LINE.test(line)) {
    return true;
  }
  for (const value of scanJsonObjects(line)) {
    const record = value as RawPart & Record<string, unknown>;
    for (const field of ENVELOPE_FIELDS) {
      const inner = record[field];
      if (typeof inner === 'string' && WAF_AUDIT_LINE.test(inner)) {
        return true;
      }
    }
  }
  if (looksEscapedJson(line)) {
    const unescaped = unescapeJsonEscapes(line);
    if (unescaped !== line && WAF_AUDIT_LINE.test(unescaped)) {
      return true;
    }
  }
  return false;
}

/** Block summaries, schema v2 diagnostic parts, and waf-audit records. Other Envoy lines are noise. */
export function isKubeWafLogLine(line: string): boolean {
  return line.includes('kubewaf.') || isSchemaV2PartLine(line) || isWafAuditLine(line);
}

function isSchemaV2PartLine(line: string): boolean {
  return /schema/.test(line) && /9801(?:0[0-9]|[1-6][0-9])/.test(line);
}

const CORAZA_RULE_ID = /\[id "(\d+)"\]/;
const CORAZA_RULE_MSG = /\[msg "((?:\\.|[^"\\])*)"\]/;
const CORAZA_UNIQUE_ID = /\[unique_id "([^"]+)"\]/;
const CORAZA_SEVERITY = /\[severity "([^"]+)"\]/;
/** kubeWAF schema v2 diagnostic parts use ids 980100–980162. */
const KUBEWAF_DIAGNOSTIC_ID = /^9801\d{2}$/;
/** CRS anomaly evaluation rules decide the block. They are not detection hits. */
const ANOMALY_EVAL_IDS = new Set(['949110', '959100']);

export interface CorazaRuleHit {
  id: string;
  message: string;
  severity?: string;
}

/**
 * Group a pod log into block summaries. A core line starts a block.
 * Following part fragments belong to it until the next core line.
 * waf-audit records are skipped so they cannot start or extend a block.
 * Schema v2 matches have no msg. Coraza warning lines for the same request
 * identify rules that actually logged and supply their message text.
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
  const parsed = blocks.map(block => ({
    timestamp: block.timestamp,
    summary: joinParts(block.parts),
  }));
  applyCorazaHits(parsed, parseCorazaRuleHits(text));
  return parsed;
}

/**
 * Coraza error-log hits keyed by unique_id.
 * kubeWAF diagnostic lines whose [msg] is the JSON summary are skipped.
 */
export function parseCorazaRuleHits(text: string): Map<string, CorazaRuleHit[]> {
  const byRequest = new Map<string, CorazaRuleHit[]>();
  const seen = new Map<string, Set<string>>();
  for (const line of text.split(/\r?\n/)) {
    for (const coraza of collectCorazaTexts(line)) {
      const ruleId = coraza.match(CORAZA_RULE_ID)?.[1];
      const uniqueId = coraza.match(CORAZA_UNIQUE_ID)?.[1];
      const rawMsg = coraza.match(CORAZA_RULE_MSG)?.[1];
      if (!ruleId || !uniqueId || rawMsg === undefined || KUBEWAF_DIAGNOSTIC_ID.test(ruleId)) {
        continue;
      }
      const message = unescapeCorazaQuoted(rawMsg).trim();
      if (!message || message.startsWith('{')) {
        continue;
      }
      let ids = seen.get(uniqueId);
      if (!ids) {
        ids = new Set();
        seen.set(uniqueId, ids);
      }
      if (ids.has(ruleId)) {
        continue;
      }
      ids.add(ruleId);
      const hit: CorazaRuleHit = { id: ruleId, message };
      const severity = coraza.match(CORAZA_SEVERITY)?.[1];
      if (severity && severity !== 'unknown') {
        hit.severity = severity;
      }
      const list = byRequest.get(uniqueId) ?? [];
      list.push(hit);
      byRequest.set(uniqueId, list);
    }
  }
  return byRequest;
}

/**
 * Coraza error-log messages keyed by unique_id then rule id.
 * kubeWAF diagnostic lines whose [msg] is the JSON summary are skipped.
 */
export function parseCorazaRuleMessages(text: string): Map<string, Map<string, string>> {
  const byRequest = new Map<string, Map<string, string>>();
  for (const [requestId, hits] of parseCorazaRuleHits(text)) {
    const byRule = new Map<string, string>();
    for (const hit of hits) {
      byRule.set(hit.id, hit.message);
    }
    byRequest.set(requestId, byRule);
  }
  return byRequest;
}

function applyCorazaHits(blocks: ParsedBlock[], hitsByRequest: Map<string, CorazaRuleHit[]>): void {
  for (const block of blocks) {
    const hits = (hitsByRequest.get(block.summary.requestId) ?? []).filter(
      hit => !ANOMALY_EVAL_IDS.has(hit.id)
    );
    if (hits.length > 0 && block.summary.schema !== 'v1') {
      block.summary.rules = firedRules(block.summary.rules, hits);
      continue;
    }
    fillRuleMessages(block.summary.rules, hits);
  }
}

/**
 * Schema v2 matches can include chain starters that never completed.
 * When Coraza logged the rules that fired, keep those ids and drop the rest.
 */
function firedRules(matches: RuleHit[], hits: CorazaRuleHit[]): RuleHit[] {
  const byId = new Map(hits.map(hit => [hit.id, hit]));
  const kept: RuleHit[] = [];
  const seen = new Set<string>();
  for (const rule of matches) {
    const hit = byId.get(rule.id);
    if (!hit) {
      continue;
    }
    kept.push(withRuleMessage(rule, hit));
    seen.add(rule.id);
  }
  for (const hit of hits) {
    if (seen.has(hit.id)) {
      continue;
    }
    kept.push(
      withRuleMessage(
        {
          id: hit.id,
          severity: hit.severity,
        },
        hit
      )
    );
    seen.add(hit.id);
  }
  return kept;
}

function fillRuleMessages(rules: RuleHit[], hits: CorazaRuleHit[]): void {
  const byId = new Map(hits.map(hit => [hit.id, hit]));
  for (const rule of rules) {
    const filled = withRuleMessage(rule, byId.get(rule.id));
    rule.msg = filled.msg;
    if (!rule.severity && filled.severity) {
      rule.severity = filled.severity;
    }
  }
}

function withRuleMessage(rule: RuleHit, hit?: CorazaRuleHit): RuleHit {
  const message = rule.msg?.trim() || hit?.message || crsRuleMessage(rule.id);
  const next: RuleHit = { ...rule };
  if (message) {
    next.msg = message;
  }
  if (!next.severity && hit?.severity) {
    next.severity = hit.severity;
  }
  return next;
}

function collectCorazaTexts(line: string): string[] {
  const texts: string[] = [];
  const seen = new Set<string>();
  const visit = (value: string, depth: number) => {
    if (!value || depth > MAX_UNWRAP_DEPTH || seen.has(value)) {
      return;
    }
    seen.add(value);
    if (value.includes('Coraza:')) {
      texts.push(value);
    }
    let index = 0;
    while (index < value.length) {
      const start = value.indexOf('{', index);
      if (start < 0) {
        break;
      }
      const end = jsonEnd(value, start);
      if (end < 0) {
        break;
      }
      try {
        const parsed = JSON.parse(value.slice(start, end)) as Record<string, unknown>;
        if (parsed && typeof parsed === 'object') {
          for (const field of ENVELOPE_FIELDS) {
            const inner = parsed[field];
            if (typeof inner === 'string') {
              visit(inner, depth + 1);
            }
          }
        }
      } catch {
        // Not a JSON object. Keep scanning.
      }
      index = Math.max(end, start + 1);
    }
    if (looksEscapedJson(value)) {
      const unescaped = unescapeJsonEscapes(value);
      if (unescaped !== value) {
        visit(unescaped, depth + 1);
      }
    }
  };
  visit(line, 0);
  return texts;
}

function unescapeCorazaQuoted(value: string): string {
  return value.replace(/\\(["\\])/g, '$1');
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
        message: ruleMessage(rule),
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

function ruleMessage(rule: RuleHit | undefined): string {
  return rule?.msg?.trim() ?? '';
}

export function matchesScope(
  summary: BlockSummary,
  scope: { policyRef: string; routes: string[]; gateways: string[] }
): boolean {
  if (summary.policy) {
    return policyAliases(scope.policyRef).includes(summary.policy);
  }
  if (!summary.route) {
    return true;
  }
  return (
    scope.routes.some(route => summary.route.includes(route)) ||
    scope.gateways.some(gateway => summary.route.includes(gateway))
  );
}

/**
 * Data-plane summaries use the compiler identity namespace/p-<WAFPolicy name>.
 * Older lines used the WAFPolicy name itself.
 */
export function policyAliases(policyRef: string): string[] {
  const { namespace, name } = policyParts(policyRef);
  if (!name) {
    return policyRef ? [policyRef] : [];
  }
  const objectName = `p-${name}`;
  const aliases = [name, objectName];
  if (namespace) {
    aliases.push(`${namespace}/${name}`, `${namespace}/${objectName}`);
  } else {
    aliases.push(policyRef);
  }
  return aliases;
}

export function policyParts(policy: string): { namespace: string; name: string } {
  const slash = policy.indexOf('/');
  if (slash <= 0) {
    return { namespace: '', name: policy };
  }
  return { namespace: policy.slice(0, slash), name: policy.slice(slash + 1) };
}
