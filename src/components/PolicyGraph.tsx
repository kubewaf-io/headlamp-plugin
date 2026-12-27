/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { Icon } from '@iconify/react';
import { SectionBox, StatusLabel } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Alert, Box, Chip, Paper, Tooltip, Typography } from '@mui/material';
import { alpha, useTheme } from '@mui/material/styles';
import { ReactNode } from 'react';
import { Condition, conditionLabel, conditionTone } from '../logic/conditions';
import { asString } from '../logic/objects';
import {
  DiagramPoint,
  DiagramPoints,
  formatPoints,
  nodeKey,
  NodePoints,
  PostureScore,
} from '../logic/posture';
import { PolicyResolution, ResolvedNode } from '../logic/resolve';
import { ObjectLink, ToneLabel } from './common';
import { gradeColor } from './ScoreMark';

export interface TargetNode {
  group: string;
  kind: string;
  name: string;
  namespace: string;
}

export function PolicyGraph({
  policyNamespace,
  policyName,
  mode,
  crsVersion,
  rulesResolved,
  targets,
  resolution,
  posture,
  points,
  bodyAccess = true,
  bodyExceptionSummary = '',
  configSummary = '',
}: {
  policyNamespace: string;
  policyName: string;
  mode: string;
  crsVersion: string;
  rulesResolved?: Condition;
  targets: TargetNode[];
  resolution: PolicyResolution;
  posture?: PostureScore;
  /** Finding points placed on diagram nodes. */
  points?: DiagramPoints;
  /** requestBodyAccess, default true. */
  bodyAccess?: boolean;
  /** Compact count of spec.requestBodyAccessExceptions. */
  bodyExceptionSummary?: string;
  /** Compact audit and metrics labels when they leave the default. */
  configSummary?: string;
}) {
  const tone = conditionTone(rulesResolved);
  return (
    <SectionBox title="How this policy is built">
      <Alert
        severity={tone === 'error' ? 'error' : tone === 'success' ? 'success' : 'info'}
        sx={{ mb: 2 }}
      >
        <strong>RulesResolved</strong> {conditionLabel(rulesResolved)}.{' '}
        {rulesResolved?.message || ''} The controller writes this condition. The diagram reads the
        objects in the cluster.
      </Alert>
      <Box sx={{ display: 'grid', gap: 0.5, justifyItems: 'center' }}>
        <NodeRow>
          {targets.length === 0 ? (
            <FlowNode
              kind="Target"
              title="No targets"
              tone="warning"
              detail="spec.targetRefs is empty"
            />
          ) : (
            targets.map(target => (
              <FlowNode
                key={`${target.kind}/${target.namespace}/${target.name}`}
                kind={target.kind || 'Target'}
                title={
                  <ObjectLink kind={target.kind} namespace={target.namespace} name={target.name} />
                }
                tone="success"
                detail={target.group}
              />
            ))
          )}
        </NodeRow>
        <DownArrow />
        <NodeRow>
          <FlowNode
            kind="WAFPolicy"
            title={<ObjectLink kind="WAFPolicy" namespace={policyNamespace} name={policyName} />}
            tone={tone || 'warning'}
            detail={[
              mode && `mode ${mode}`,
              crsVersion && `CRS ${crsVersion}`,
              bodyAccess ? '' : 'body off',
              bodyExceptionSummary,
              configSummary,
            ]
              .filter(Boolean)
              .join(' · ')}
            status={
              <StatusLabel status={tone}>
                {conditionLabel(rulesResolved, 'No condition')}
              </StatusLabel>
            }
            points={policyDeductionPoints(points, policyNamespace, policyName)}
            summary={posture ? <PolicyScore posture={posture} points={points} /> : undefined}
          />
        </NodeRow>
        <DownArrow />
        <NodeRow>
          {resolution.ruleSets.length === 0 ? (
            <FlowNode kind="RuleSet" title="None" tone="" detail="No ruleSetRefs" />
          ) : (
            resolution.ruleSets.map(node => (
              <ResolvedCard key={cardKey(node)} node={node} points={bucketFor(points, node)} />
            ))
          )}
        </NodeRow>
        <DownArrow />
        {resolution.objects.length === 0 ? (
          <NodeRow>
            <FlowNode
              kind="Objects"
              title="None"
              tone=""
              detail="No CRS, includes, exclusions, collections, or rules"
            />
          </NodeRow>
        ) : (
          chunkBalanced(resolution.objects).map(row => (
            <NodeRow key={row.map(cardKey).join('|')}>
              {row.map(node => (
                <ResolvedCard key={cardKey(node)} node={node} points={bucketFor(points, node)} />
              ))}
            </NodeRow>
          ))
        )}
      </Box>
      {crsVersion && (
        <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
          Engine CRS version {crsVersion} comes from WAFPolicy status. Paranoia and thresholds are
          fields on the CRS object.
        </Typography>
      )}
      <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mt: 2 }}>
        <ToneLabel tone="success">Ready or present</ToneLabel>
        <ToneLabel tone="warning">Not reported</ToneLabel>
        <ToneLabel tone="error">Not ready or not permitted</ToneLabel>
        <Chip size="small" color="success" label="+N" />
        <Chip size="small" color="error" label="−N" />
        <Chip size="small" variant="outlined" label="0" />
      </Box>
      <Typography variant="caption" color="text.secondary">
        Green points were added. Red points were subtracted. A zero is an info finding and does not
        change the score. The policy card sums every finding.
      </Typography>
      {points && points.other.length > 0 && (
        <Box sx={{ mt: 2 }}>
          <Typography variant="subtitle2">Other findings</Typography>
          {points.other.map((item, index) => (
            <Typography key={`${item.reason}-${index}`} variant="body2" color="text.secondary">
              {formatPoints(item.points)}
              {item.ruleId ? ` rule ${item.ruleId}` : ''} {item.reason}
            </Typography>
          ))}
        </Box>
      )}
      {resolution.issues.length > 0 && (
        <Box sx={{ mt: 2 }}>
          {resolution.issues.slice(0, 6).map(issue => (
            <Typography key={issue} variant="body2" color="text.secondary">
              {issue}
            </Typography>
          ))}
        </Box>
      )}
    </SectionBox>
  );
}

function chunkBalanced<T>(items: T[]): T[][] {
  if (items.length <= 4) {
    return [items];
  }
  const midpoint = Math.ceil(items.length / 2);
  return [items.slice(0, midpoint), items.slice(midpoint)];
}

function PolicyScore({ posture, points }: { posture: PostureScore; points?: DiagramPoints }) {
  return (
    <Box sx={{ mt: 1 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <Chip
          size="small"
          label={posture.grade}
          color={gradeColor(posture.grade)}
          sx={{ fontWeight: 700, minWidth: 32 }}
        />
        <Typography variant="body2">
          {posture.value}
          /100
        </Typography>
      </Box>
      {points && (
        <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 0.5 }}>
          plus +{points.plus} · minus −{points.minus}
        </Typography>
      )}
    </Box>
  );
}

function ResolvedCard({ node, points }: { node: ResolvedNode; points?: NodePoints }) {
  const tone = node.status === 'ok' ? 'success' : node.status === 'warning' ? 'warning' : 'error';
  return (
    <FlowNode
      kind={node.kind}
      title={<ObjectLink kind={node.kind} namespace={node.namespace} name={node.name} />}
      tone={tone}
      detail={node.detail || node.via}
      points={points}
      status={<StatusLabel status={tone}>{node.statusText}</StatusLabel>}
    />
  );
}

function bucket(points: DiagramPoints | undefined, kind: string, namespace: string, name: string) {
  return points?.nodes[nodeKey(kind, namespace, name)];
}

function bucketFor(points: DiagramPoints | undefined, node: ResolvedNode) {
  return bucket(points, node.kind, node.namespace, node.name);
}

/** Policy-card badges show deductions that belong to the WAFPolicy, such as body exceptions. */
function policyDeductionPoints(
  points: DiagramPoints | undefined,
  namespace: string,
  name: string
): NodePoints | undefined {
  const found = bucket(points, 'WAFPolicy', namespace, name);
  if (!found) {
    return undefined;
  }
  const findings = found.findings.filter(item => item.points < 0);
  if (findings.length === 0) {
    return undefined;
  }
  const minus = findings.reduce((sum, item) => sum + -item.points, 0);
  return { plus: 0, minus, net: -minus, findings };
}

function FlowNode({
  kind,
  title,
  detail,
  tone,
  status,
  points,
  summary,
}: {
  kind: string;
  title: ReactNode;
  detail?: string;
  tone: 'success' | 'warning' | 'error' | '';
  status?: ReactNode;
  points?: NodePoints;
  summary?: ReactNode;
}) {
  const theme = useTheme();
  const color = tone ? theme.palette[tone].main : theme.palette.divider;
  return (
    <Paper
      variant="outlined"
      sx={{
        width: 236,
        minHeight: 148,
        p: 1.75,
        boxSizing: 'border-box',
        display: 'flex',
        flexDirection: 'column',
        borderColor: color,
        backgroundColor: tone
          ? alpha(color, theme.palette.mode === 'dark' ? 0.18 : 0.08)
          : 'background.paper',
      }}
    >
      <Box
        sx={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 1 }}
      >
        <Typography variant="caption" color="text.secondary" sx={{ lineHeight: 1.3 }}>
          {kind}
        </Typography>
        <PointBadges bucket={points} />
      </Box>
      <Typography variant="subtitle2" sx={{ mt: 0.75, wordBreak: 'break-word', lineHeight: 1.35 }}>
        {title}
      </Typography>
      {status && <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5, mt: 1 }}>{status}</Box>}
      {summary}
      {detail && (
        <Typography variant="body2" color="text.secondary" sx={{ mt: 'auto', pt: 1 }}>
          {detail}
        </Typography>
      )}
    </Paper>
  );
}

function PointBadges({ bucket }: { bucket?: NodePoints }) {
  if (!bucket || bucket.findings.length === 0) {
    return null;
  }
  return (
    <Tooltip title={<FindingTip findings={bucket.findings} />}>
      <Box sx={{ display: 'flex', gap: 0.5, flexShrink: 0 }}>
        {bucket.plus > 0 && <ScoreChip label={`+${bucket.plus}`} tone="success" />}
        {bucket.minus > 0 && <ScoreChip label={`−${bucket.minus}`} tone="error" />}
        {bucket.plus === 0 && bucket.minus === 0 && <ScoreChip label="0" tone="" />}
      </Box>
    </Tooltip>
  );
}

function ScoreChip({ label, tone }: { label: string; tone: 'success' | 'error' | '' }) {
  return (
    <Chip
      size="small"
      color={tone || 'default'}
      variant={tone ? 'filled' : 'outlined'}
      label={label}
      sx={{ height: 22, fontWeight: 700, '& .MuiChip-label': { px: 0.75 } }}
    />
  );
}

function FindingTip({ findings }: { findings: DiagramPoint[] }) {
  return (
    <Box>
      {findings.map((item, index) => (
        <Typography key={`${item.reason}-${index}`} variant="caption" component="div">
          {formatPoints(item.points)}
          {item.ruleId ? ` rule ${item.ruleId}` : ''} {item.reason}
        </Typography>
      ))}
    </Box>
  );
}

function NodeRow({ children }: { children: ReactNode }) {
  return (
    <Box
      sx={{
        display: 'flex',
        flexWrap: 'wrap',
        gap: 2,
        justifyContent: 'center',
        alignItems: 'stretch',
        width: '100%',
      }}
    >
      {children}
    </Box>
  );
}

function DownArrow() {
  const theme = useTheme();
  return (
    <Box
      sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', height: 28 }}
      aria-hidden="true"
    >
      <Box sx={{ width: '1px', flex: 1, bgcolor: 'divider' }} />
      <Icon icon="mdi:chevron-down" width={20} color={theme.palette.text.secondary} />
    </Box>
  );
}

export function targetNodes(namespace: string, refs: unknown): TargetNode[] {
  if (!Array.isArray(refs)) {
    return [];
  }
  return refs.map(item => {
    const record = item && typeof item === 'object' ? (item as Record<string, unknown>) : {};
    return {
      group: asString(record.group),
      kind: asString(record.kind),
      name: asString(record.name),
      namespace,
    };
  });
}

function cardKey(node: ResolvedNode): string {
  return `${node.kind}/${node.namespace}/${node.name}/${node.via}/${node.statusText}`;
}
