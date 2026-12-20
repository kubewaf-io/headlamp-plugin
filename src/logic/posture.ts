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
 * The operator's static posture score, status.score and status.findings.
 * Possible points are the maxima in internal/score.Weights. The published
 * value and grade are read from status. They are not recomputed here.
 * Grades: A 90-100, B 75-89, C 60-74, D 40-59, F below 40.
 */

import {
  isRequestBodyExceptionReason,
  requestBodyExceptionCapped,
  requestBodyExceptionIndex,
} from './requestbody';

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

/**
 * A CrowdSecCollection does not change the score. The operator branch
 * cursor/crowdsec-collection-6c9c still publishes Finding as points, reason,
 * and ruleId only. Until it tags findings, a collection reference is read from
 * crowdSecCollection or csc ("namespace/name" or {namespace, name}), from
 * source or resource when kind is CrowdSecCollection, or from a reason prefix
 * "CrowdSecCollection ns/name" (also "crowdsec" or "csc"). info or ruleCount
 * on a 0-point finding is the neutral rule-count note.
 */
export interface CrowdSecRef {
  namespace: string;
  name: string;
}

export interface Finding {
  points: number;
  reason: string;
  ruleId?: number;
  crowdSec?: CrowdSecRef;
  info?: boolean;
  ruleCount?: number;
}

export interface PostureScore {
  value: number;
  grade: Grade;
  observedGeneration?: number;
  findings: Finding[];
}

export interface ScoreResource {
  kind: string;
  namespace: string;
  name: string;
}

export interface ScoringRule {
  id: string;
  name: string;
  possible: number;
  earned: number;
  /** Points not earned, or points deducted. Never negative. */
  lost: number;
  passed: boolean;
  noted: boolean;
  reason: string;
  hint: string;
  ruleId?: number;
  resource?: ScoreResource;
  crowdSec?: CrowdSecRef;
  info?: boolean;
  ruleCount?: number;
}

export interface ResolvedRef {
  kind: string;
  namespace: string;
  name: string;
  labels?: Record<string, string>;
}

/** Maxima from internal/score.Weights. The six posture lines sum to 100. */
export const POSTURE_MAX = {
  paranoia: 45,
  mode: 15,
  inspection: 10,
  requestBody: 8,
  responseBody: 7,
  baseline: 15,
} as const;

export function gradeFor(value: number): Grade {
  if (value >= 90) {
    return 'A';
  }
  if (value >= 75) {
    return 'B';
  }
  if (value >= 60) {
    return 'C';
  }
  if (value >= 40) {
    return 'D';
  }
  return 'F';
}

export function parsePosture(status: unknown): PostureScore | undefined {
  if (!status || typeof status !== 'object') {
    return undefined;
  }
  const record = status as { score?: unknown; findings?: unknown };
  const score = record.score;
  if (!score || typeof score !== 'object') {
    return undefined;
  }
  const fields = score as { value?: unknown; grade?: unknown; observedGeneration?: unknown };
  if (typeof fields.value !== 'number' || !Number.isFinite(fields.value)) {
    return undefined;
  }
  const grade = isGrade(fields.grade) ? fields.grade : gradeFor(fields.value);
  return {
    value: fields.value,
    grade,
    observedGeneration:
      typeof fields.observedGeneration === 'number' ? fields.observedGeneration : undefined,
    findings: parseFindings(record.findings),
  };
}

export function parseFindings(value: unknown): Finding[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const findings: Finding[] = [];
  for (const item of value) {
    if (!item || typeof item !== 'object') {
      continue;
    }
    const record = item as Record<string, unknown>;
    if (typeof record.points !== 'number' || typeof record.reason !== 'string') {
      continue;
    }
    const crowdSec = crowdSecOf(record, record.reason);
    const ruleCount = typeof record.ruleCount === 'number' ? record.ruleCount : undefined;
    findings.push({
      points: record.points,
      reason: record.reason,
      ruleId: typeof record.ruleId === 'number' ? record.ruleId : undefined,
      crowdSec,
      info: isInfoFinding(record, record.points, record.reason, crowdSec, ruleCount),
      ruleCount,
    });
  }
  return findings;
}

export function scoringRules(
  findings: Finding[],
  resolved: ResolvedRef[],
  policy: ScoreResource
): ScoringRule[] {
  const used = new Set<Finding>();
  const winner = crsWinner(findings) ?? onlyOf(resolved, 'CRS');
  const rules: ScoringRule[] = POSTURE.map(rule => {
    const finding = findings.find(item => !used.has(item) && rule.matches(item.reason));
    if (finding) {
      used.add(finding);
    }
    const earned = finding?.points ?? 0;
    const lost = Math.max(0, rule.possible - earned);
    return {
      id: rule.id,
      name: rule.name,
      possible: rule.possible,
      earned,
      lost,
      passed: earned === rule.possible,
      noted: false,
      reason: finding?.reason ?? '',
      hint: postureHint(rule.id, finding?.reason, earned, rule.possible),
      resource: resourceForPosture(rule.id, resolved, policy, winner),
    };
  });
  for (const finding of findings) {
    if (used.has(finding)) {
      continue;
    }
    const resource = findingResource(finding, resolved, policy);
    rules.push({
      id: `finding-${rules.length}`,
      name: findingName(finding),
      possible: 0,
      earned: finding.points,
      lost: finding.points < 0 ? -finding.points : 0,
      passed: finding.points >= 0,
      noted: finding.points === 0,
      reason: finding.reason,
      hint: findingHint(finding),
      ruleId: finding.ruleId,
      resource,
      crowdSec: finding.crowdSec,
      info: finding.info,
      ruleCount: finding.ruleCount,
    });
  }
  return rules;
}

export function pointsLost(rule: ScoringRule): number {
  return rule.lost;
}

export function nodeKey(kind: string, namespace: string, name: string): string {
  return `${kind}/${namespace}/${name}`;
}

export interface DiagramPoint {
  points: number;
  reason: string;
  ruleId?: number;
  info?: boolean;
}

export interface NodePoints {
  plus: number;
  minus: number;
  net: number;
  findings: DiagramPoint[];
}

export interface DiagramPoints {
  /** Keyed by kind/namespace/name for nodes drawn on the policy diagram. */
  nodes: Record<string, NodePoints>;
  other: DiagramPoint[];
  plus: number;
  minus: number;
  net: number;
}

const DIAGRAM_KINDS = [
  'WAFPolicy',
  'RuleSet',
  'CRS',
  'Include',
  'Exclusion',
  'SecRule',
  'SecAction',
  'CrowdSecCollection',
] as const;

const KIND_PREFIX =
  /^(?:Exclusion|SecRule|SecAction|Include|CRS|CrowdSecCollection|RuleSet|WAFPolicy|csc)\s+([^/\s]+)\/(\S+)/i;

/**
 * Place each published finding on the diagram node scoringRules already names.
 * A reason that starts with "<Kind> namespace/name" is the fallback when that
 * match is empty. Findings that still name nothing on the diagram are other.
 */
export function diagramScores(
  findings: Finding[],
  resolved: ResolvedRef[],
  policy: ScoreResource,
  present: ScoreResource[]
): DiagramPoints {
  const presentKeys = new Set(present.map(item => nodeKey(item.kind, item.namespace, item.name)));
  presentKeys.add(nodeKey(policy.kind, policy.namespace, policy.name));
  const nodes: Record<string, NodePoints> = {};
  const other: DiagramPoint[] = [];
  let plus = 0;
  let minus = 0;
  for (const rule of scoringRules(findings, resolved, policy)) {
    if (!rule.reason) {
      continue;
    }
    const point: DiagramPoint = {
      points: rule.earned,
      reason: rule.reason,
      ruleId: rule.ruleId,
      info: rule.info,
    };
    if (point.points > 0) {
      plus += point.points;
    } else if (point.points < 0) {
      minus += -point.points;
    }
    const resource = rule.resource ?? kindFromReason(rule.reason);
    const key = resource ? nodeKey(resource.kind, resource.namespace, resource.name) : '';
    if (!resource || !presentKeys.has(key)) {
      other.push(point);
      continue;
    }
    const bucket = nodes[key] ?? { plus: 0, minus: 0, net: 0, findings: [] };
    bucket.findings.push(point);
    if (point.points > 0) {
      bucket.plus += point.points;
    } else if (point.points < 0) {
      bucket.minus += -point.points;
    }
    bucket.net += point.points;
    nodes[key] = bucket;
  }
  return { nodes, other, plus, minus, net: plus - minus };
}

export function formatPoints(value: number): string {
  if (value > 0) {
    return `+${value}`;
  }
  if (value < 0) {
    return `−${-value}`;
  }
  return '0';
}

function kindFromReason(reason: string): ScoreResource | undefined {
  const match = KIND_PREFIX.exec(reason);
  if (!match) {
    return undefined;
  }
  const raw = reason.slice(0, reason.indexOf(' '));
  const kind =
    raw.toLowerCase() === 'csc'
      ? 'CrowdSecCollection'
      : DIAGRAM_KINDS.find(item => item.toLowerCase() === raw.toLowerCase());
  if (!kind) {
    return undefined;
  }
  return { kind, namespace: match[1], name: match[2].replace(/[.,:;]+$/, '') };
}

/** Diagram nodes a failing scoring rule is about. */
export function scoreMarkKeys(rules: ScoringRule[]): string[] {
  const keys = new Set<string>();
  for (const rule of rules) {
    if (rule.passed || rule.noted || !rule.resource) {
      continue;
    }
    keys.add(nodeKey(rule.resource.kind, rule.resource.namespace, rule.resource.name));
  }
  return [...keys];
}

function isGrade(value: unknown): value is Grade {
  return value === 'A' || value === 'B' || value === 'C' || value === 'D' || value === 'F';
}

const POSTURE: {
  id: string;
  name: string;
  possible: number;
  matches: (reason: string) => boolean;
}[] = [
  {
    id: 'paranoia',
    name: 'Blocking paranoia',
    possible: POSTURE_MAX.paranoia,
    matches: reason => /^paranoia [1-4]$/.test(reason),
  },
  {
    id: 'mode',
    name: 'Engine mode',
    possible: POSTURE_MAX.mode,
    matches: reason => reason === 'Blocking' || reason === 'DetectionOnly',
  },
  {
    id: 'inspection',
    name: 'Inspection',
    possible: POSTURE_MAX.inspection,
    matches: reason => reason === 'Full inspection' || reason === 'RequestOnly inspection',
  },
  {
    id: 'request-body',
    name: 'Request body access',
    possible: POSTURE_MAX.requestBody,
    matches: reason => reason === 'request body access',
  },
  {
    id: 'response-body',
    name: 'Response body access',
    possible: POSTURE_MAX.responseBody,
    matches: reason => reason === 'response body access',
  },
  {
    id: 'baseline',
    name: 'Baseline RuleSet',
    possible: POSTURE_MAX.baseline,
    matches: reason => reason === 'baseline RuleSet applied',
  },
];

function postureHint(
  id: string,
  reason: string | undefined,
  earned: number,
  possible: number
): string {
  if (earned === possible) {
    return 'This rule is at its maximum.';
  }
  switch (id) {
    case 'paranoia':
      return 'Paranoia 4 is 45, 3 is 38, 2 is 30, and 1 is 20. Detection paranoia does not add points.';
    case 'mode':
      return reason === 'DetectionOnly'
        ? 'Blocking is worth 15. DetectionOnly is worth 3.'
        : 'Blocking is worth 15.';
    case 'inspection':
      return 'Full inspection is worth 10. RequestOnly is worth 4.';
    case 'request-body':
      return 'Turning on request body access is worth 8.';
    case 'response-body':
      return 'Turning on response body access is worth 7.';
    case 'baseline':
      return 'A RuleSet named baseline, or labeled kubewaf.io/tier=baseline, is worth 15.';
    default:
      return '';
  }
}

function findingHint(finding: Finding): string {
  if (finding.info && finding.crowdSec) {
    const count = finding.ruleCount;
    const countText =
      count === undefined
        ? ''
        : ` It records ${count} translated ${count === 1 ? 'rule' : 'rules'}.`;
    return `This collection is neutral and does not change the score.${countText}`;
  }
  if (finding.info) {
    return 'This finding is informational and does not change the score.';
  }
  if (finding.crowdSec && finding.points < 0) {
    return 'This weakening is in the translated SecLang for this collection. Narrow or remove that directive. The collection itself does not change the score.';
  }
  const reason = finding.reason;
  if (reason.startsWith('CRSOverridden ')) {
    return 'Another CRS replaced this one. The line is worth 0 unless the winner lowered paranoia.';
  }
  if (reason.startsWith('CRS paranoia decreased versus ')) {
    return 'The winning CRS is below the paranoia of the CRS it replaced. That costs 2.';
  }
  if (reason.includes('removes a protected rule') || reason.includes('changes enforcement')) {
    return 'Drop the exclusion or the SecRule action that removes a protected rule or turns enforcement off.';
  }
  if (reason.startsWith('exclusion ') || reason.includes('removes ')) {
    return 'Narrow the exclusion with a target, an exact path, or a method list, or remove it. The reason is the operator formula.';
  }
  if (isRequestBodyExceptionReason(reason)) {
    const cap = requestBodyExceptionCapped(reason)
      ? ' The list together cannot deduct more than 8, so this entry is capped.'
      : ' The list together cannot deduct more than 8.';
    return `Narrow the path or method list, or remove the exception. Each exception deducts 8 times the path and method factors.${cap}`;
  }
  if (
    reason.startsWith('inbound anomaly threshold') ||
    reason.startsWith('outbound anomaly threshold')
  ) {
    return 'The CRS defaults are inbound 5 and outbound 4. A higher threshold costs points.';
  }
  if (reason.startsWith('sampling percentage')) {
    return 'Sampling below 100 costs points. 100 keeps the CRS default.';
  }
  if (reason.startsWith('allowed method ')) {
    return 'TRACE and CONNECT each cost 3.';
  }
  if (reason.includes('omits') && reason.includes('CRS defaults')) {
    return 'Put the omitted CRS defaults back.';
  }
  if (reason.includes('above ')) {
    return 'A limit above the crs-setup example costs 1.';
  }
  if (reason.endsWith('anomaly score') || /anomaly score \d+$/.test(reason)) {
    return 'CRS defaults are critical 5, error 4, warning 3, and notice 2.';
  }
  if (reason === 'skip response analysis') {
    return 'Leave skip response analysis unset.';
  }
  if (reason === 'allow method override parameter') {
    return 'Leave the method override parameter unset.';
  }
  if (finding.points < 0) {
    return 'This finding lowers the posture score. The reason is the operator text.';
  }
  return 'This finding does not lower the score.';
}

function findingName(finding: Finding): string {
  if (finding.crowdSec && finding.info) {
    return 'CrowdSec rules';
  }
  if (finding.crowdSec) {
    return 'CrowdSec SecLang';
  }
  if (finding.ruleId) {
    return `Rule ${finding.ruleId}`;
  }
  if (finding.reason.startsWith('exclusion ')) {
    return 'Exclusion';
  }
  if (isRequestBodyExceptionReason(finding.reason)) {
    const index = requestBodyExceptionIndex(finding.reason);
    return index === undefined ? 'Request body exception' : `Request body exception ${index}`;
  }
  if (finding.reason.startsWith('CRS')) {
    return 'CRS override';
  }
  return 'Adjustment';
}

function resourceForPosture(
  id: string,
  resolved: ResolvedRef[],
  policy: ScoreResource,
  winner: ScoreResource | undefined
): ScoreResource | undefined {
  if (id === 'paranoia') {
    return winner;
  }
  if (id === 'baseline') {
    const named = resolved.find(
      item =>
        item.kind === 'RuleSet' &&
        (item.name === 'baseline' || item.labels?.['kubewaf.io/tier'] === 'baseline')
    );
    return named ? refOf(named) : undefined;
  }
  if (id === 'mode' || id === 'inspection' || id === 'request-body' || id === 'response-body') {
    return policy;
  }
  return undefined;
}

function findingResource(
  finding: Finding,
  resolved: ResolvedRef[],
  policy: ScoreResource
): ScoreResource | undefined {
  if (finding.crowdSec) {
    return {
      kind: 'CrowdSecCollection',
      namespace: finding.crowdSec.namespace,
      name: finding.crowdSec.name,
    };
  }
  if (isRequestBodyExceptionReason(finding.reason)) {
    return policy;
  }
  return resourceFromReason(finding.reason, resolved);
}

function crsWinner(findings: Finding[]): ScoreResource | undefined {
  for (const finding of findings) {
    const match = finding.reason.match(/^CRSOverridden \S+ by ([^/\s]+)\/([^\s]+)/);
    if (match) {
      return { kind: 'CRS', namespace: match[1], name: match[2] };
    }
  }
  return undefined;
}

function onlyOf(resolved: ResolvedRef[], kind: string): ScoreResource | undefined {
  const matches = resolved.filter(item => item.kind === kind);
  return matches.length === 1 ? refOf(matches[0]) : undefined;
}

function refOf(item: ResolvedRef): ScoreResource {
  return { kind: item.kind, namespace: item.namespace, name: item.name };
}

const CSC_REASON = /\b(?:CrowdSecCollection|crowdsec|csc)\s+([^/\s]+)\/([^/\s]+)/;

function crowdSecOf(record: Record<string, unknown>, reason: string): CrowdSecRef | undefined {
  return (
    namedCollection(record.crowdSecCollection) ||
    namedCollection(record.csc) ||
    kindedRef(record.source) ||
    kindedRef(record.resource) ||
    reasonRef(reason)
  );
}

function namedCollection(value: unknown): CrowdSecRef | undefined {
  if (typeof value === 'string') {
    return pairRef(value);
  }
  return namedRef(value);
}

function kindedRef(value: unknown): CrowdSecRef | undefined {
  if (!value || typeof value !== 'object') {
    return undefined;
  }
  const record = value as Record<string, unknown>;
  const kind = record.kind;
  if (kind !== 'CrowdSecCollection' && kind !== 'csc') {
    return undefined;
  }
  return namedRef(record);
}

function namedRef(value: unknown): CrowdSecRef | undefined {
  if (!value || typeof value !== 'object') {
    return undefined;
  }
  const record = value as Record<string, unknown>;
  const namespace = record.namespace;
  const name = record.name;
  if (typeof namespace !== 'string' || typeof name !== 'string' || !namespace || !name) {
    return undefined;
  }
  return { namespace, name };
}

function pairRef(value: string): CrowdSecRef | undefined {
  const match = /^([^/\s]+)\/([^/\s]+)$/.exec(value);
  if (!match) {
    return undefined;
  }
  return { namespace: match[1], name: match[2] };
}

function reasonRef(reason: string): CrowdSecRef | undefined {
  const match = CSC_REASON.exec(reason);
  if (!match) {
    return undefined;
  }
  return { namespace: match[1], name: match[2] };
}

function isInfoFinding(
  record: Record<string, unknown>,
  points: number,
  reason: string,
  crowdSec: CrowdSecRef | undefined,
  ruleCount: number | undefined
): boolean {
  if (points !== 0) {
    return false;
  }
  if (record.info === true) {
    return true;
  }
  if (!crowdSec) {
    return false;
  }
  if (ruleCount !== undefined) {
    return true;
  }
  return /\d+\s+rules?\b/i.test(reason) || /rule count/i.test(reason);
}

export function resourceFromReason(
  reason: string,
  resolved: ResolvedRef[]
): ScoreResource | undefined {
  const exclusion = reason.match(/^exclusion ([^/\s]+)\/([^\s]+)/);
  if (exclusion) {
    return { kind: 'Exclusion', namespace: exclusion[1], name: exclusion[2] };
  }
  const overridden = reason.match(/^CRSOverridden ([^/\s]+)\/(\S+)/);
  if (overridden) {
    return { kind: 'CRS', namespace: overridden[1], name: overridden[2].split(' ')[0] };
  }
  const decreased = reason.match(/^CRS paranoia decreased versus ([^/\s]+)\/(\S+)/);
  if (decreased) {
    return { kind: 'CRS', namespace: decreased[1], name: decreased[2] };
  }
  if (reason === 'a rule changes enforcement' || reason === 'removes a protected rule') {
    return onlyOf(resolved, 'SecRule') ?? onlyOf(resolved, 'SecAction');
  }
  return undefined;
}
