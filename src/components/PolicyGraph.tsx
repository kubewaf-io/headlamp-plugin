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
import { ScoreMark } from './ScoreMark';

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
}) {
  const theme = useTheme();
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
      <Box sx={{ display: 'grid', gap: 1 }}>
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
            detail={[mode && `mode ${mode}`, crsVersion && `CRS ${crsVersion}`]
              .filter(Boolean)
              .join(' · ')}
            status={
              <StatusLabel status={tone}>
                {conditionLabel(rulesResolved, 'No condition')}
              </StatusLabel>
            }
            points={bucket(points, 'WAFPolicy', policyNamespace, policyName)}
            summary={
              posture ? (
                <Box sx={{ mt: 0.5 }}>
                  <ScoreMark value={posture.value} grade={posture.grade} />
                  {points && (
                    <Typography variant="caption" color="text.secondary" component="div">
                      All findings +{points.plus} / −{points.minus}
                    </Typography>
                  )}
                </Box>
              ) : undefined
            }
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
        <NodeRow>
          {resolution.objects.length === 0 ? (
            <FlowNode
              kind="Objects"
              title="None"
              tone=""
              detail="No CRS, includes, exclusions, collections, or rules"
            />
          ) : (
            resolution.objects.map(node => (
              <ResolvedCard key={cardKey(node)} node={node} points={bucketFor(points, node)} />
            ))
          )}
        </NodeRow>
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
        change the score. Several findings on one node show the plus total and the minus total.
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
      <Box
        sx={{
          mt: 2,
          height: 4,
          borderRadius: 1,
          backgroundColor: alpha(theme.palette.primary.main, 0.2),
        }}
      />
    </SectionBox>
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
        p: 1.5,
        minWidth: 190,
        maxWidth: 280,
        borderColor: color,
        backgroundColor: tone ? alpha(color, 0.08) : 'transparent',
      }}
    >
      <Typography variant="caption" color="text.secondary">
        {kind}
      </Typography>
      <Typography variant="subtitle2" sx={{ wordBreak: 'break-word' }}>
        {title}
      </Typography>
      {status}
      {summary}
      <PointBadges bucket={points} />
      {detail && (
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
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
      <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap', alignItems: 'center', mt: 0.5 }}>
        {bucket.plus > 0 && <Chip size="small" color="success" label={`+${bucket.plus}`} />}
        {bucket.minus > 0 && <Chip size="small" color="error" label={`−${bucket.minus}`} />}
        {bucket.plus === 0 && bucket.minus === 0 && (
          <Chip size="small" variant="outlined" label="0" />
        )}
        {bucket.findings.length > 1 && bucket.plus > 0 && bucket.minus > 0 && (
          <Typography variant="caption" color="text.secondary">
            sum {formatPoints(bucket.net)}
          </Typography>
        )}
      </Box>
    </Tooltip>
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
    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1.5, justifyContent: 'center' }}>
      {children}
    </Box>
  );
}

function DownArrow() {
  return (
    <Box
      sx={{ display: 'flex', justifyContent: 'center', color: 'text.secondary' }}
      aria-hidden="true"
    >
      <Icon icon="mdi:arrow-down" width={22} />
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
