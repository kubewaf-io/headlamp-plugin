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
import { Alert, Box, Paper, Typography } from '@mui/material';
import { alpha, useTheme } from '@mui/material/styles';
import { ReactNode } from 'react';
import { Condition, conditionLabel, conditionTone } from '../logic/conditions';
import { asString } from '../logic/objects';
import { PolicyResolution, ResolvedNode } from '../logic/resolve';
import { ObjectLink, ToneLabel } from './common';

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
  scoreMarks = [],
}: {
  policyNamespace: string;
  policyName: string;
  mode: string;
  crsVersion: string;
  rulesResolved?: Condition;
  targets: TargetNode[];
  resolution: PolicyResolution;
  /** Kind/namespace/name keys for nodes a failing scoring rule is about. */
  scoreMarks?: string[];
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
            title={
              <ObjectLink kind="WAFPolicy" namespace={policyNamespace} name={policyName} />
            }
            tone={tone || 'warning'}
            detail={[mode && `mode ${mode}`, crsVersion && `CRS ${crsVersion}`]
              .filter(Boolean)
              .join(' · ')}
            status={
              <StatusLabel status={tone}>
                {conditionLabel(rulesResolved, 'No condition')}
              </StatusLabel>
            }
            marked={scoreMarks.includes(`WAFPolicy/${policyNamespace}/${policyName}`)}
          />
        </NodeRow>
        <DownArrow />
        <NodeRow>
          {resolution.ruleSets.length === 0 ? (
            <FlowNode kind="RuleSet" title="None" tone="" detail="No ruleSetRefs" />
          ) : (
            resolution.ruleSets.map(node => (
              <ResolvedCard
                key={cardKey(node)}
                node={node}
                marked={scoreMarks.includes(markKey(node))}
              />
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
              <ResolvedCard
                key={cardKey(node)}
                node={node}
                marked={scoreMarks.includes(markKey(node))}
              />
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
        <ToneLabel tone="warning">Affects the score</ToneLabel>
      </Box>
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

function ResolvedCard({ node, marked }: { node: ResolvedNode; marked: boolean }) {
  const tone = node.status === 'ok' ? 'success' : node.status === 'warning' ? 'warning' : 'error';
  return (
    <FlowNode
      kind={node.kind}
      title={<ObjectLink kind={node.kind} namespace={node.namespace} name={node.name} />}
      tone={tone}
      detail={node.detail || node.via}
      marked={marked}
      status={<StatusLabel status={tone}>{node.statusText}</StatusLabel>}
    />
  );
}

function markKey(node: ResolvedNode): string {
  return `${node.kind}/${node.namespace}/${node.name}`;
}

function FlowNode({
  kind,
  title,
  detail,
  tone,
  status,
  marked = false,
}: {
  kind: string;
  title: ReactNode;
  detail?: string;
  tone: 'success' | 'warning' | 'error' | '';
  status?: ReactNode;
  marked?: boolean;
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
      {marked && <StatusLabel status="warning">Affects the score</StatusLabel>}
      {detail && (
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
          {detail}
        </Typography>
      )}
    </Paper>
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
