/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { Link, SectionBox } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Alert,
  Box,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ObjectLink } from '../components/common';
import { ScoreMark } from '../components/ScoreMark';
import { countByKind, crdInstalled, ListedObject, useCatalog, useCrdState } from '../hooks';
import { KindInfo, KINDS } from '../kinds';
import { asConditions, Condition, failingConditions } from '../logic/conditions';
import { Grade, gradeFor, parsePosture, PostureScore } from '../logic/posture';

export function Overview() {
  const crds = useCrdState();
  const catalog = useCatalog();
  const counts = countByKind(catalog.items);
  const installed = KINDS.filter(kind => crdInstalled(crds, kind.crdName) !== false);
  const missing = KINDS.filter(kind => crdInstalled(crds, kind.crdName) === false);
  const attention = catalog.items.flatMap(item =>
    failingConditions(asConditions(recordStatus(item))).map(condition => ({
      item,
      condition,
      kind: KINDS.find(kind => kind.kind === item.jsonData.kind),
    }))
  );

  return (
    <Box sx={{ display: 'grid', gap: 2, px: { xs: 1, md: 2 }, pt: 2, pb: 6 }}>
      <Typography variant="h4" component="h1">
        kubeWAF
      </Typography>
      <Typography variant="body2" color="text.secondary">
        Policies, rule sets, collections, and the objects they resolve. Counts follow the namespaces
        selected in Headlamp. A CrowdSecCollection with Ready not True is listed with the other
        failing conditions.
      </Typography>
      {missing.length === KINDS.length && !crds.loading && (
        <Alert severity="info">
          The kubeWAF CRDs are not installed in this cluster. Lists stay empty until the operator is
          installed. This page does not invent resources.
        </Alert>
      )}
      {missing.length > 0 && missing.length < KINDS.length && (
        <Alert severity="warning">
          Missing CRDs: {missing.map(kind => kind.crdName).join(', ')}.
        </Alert>
      )}
      <Box
        sx={{
          display: 'grid',
          gap: 2,
          gridTemplateColumns: { xs: '1fr 1fr', md: 'repeat(4, minmax(0, 1fr))' },
        }}
      >
        {installed.map(kind => (
          <CountCard key={kind.id} kind={kind} count={counts[kind.kind] ?? 0} />
        ))}
      </Box>
      <GradeBoard items={catalog.items} />
      <SectionBox title="Needs attention">
        {attention.length === 0 ? (
          <Typography variant="body2" color="text.secondary">
            No resources have a failing condition.
          </Typography>
        ) : (
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Kind</TableCell>
                <TableCell>Object</TableCell>
                <TableCell>Condition</TableCell>
                <TableCell>Reason</TableCell>
                <TableCell>Message</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {attention.map(({ item, condition, kind }) => (
                <TableRow key={`${item.metadata?.uid}-${condition.type}`}>
                  <TableCell>{kind?.kind || item.jsonData.kind}</TableCell>
                  <TableCell>
                    <ObjectLink
                      kind={item.jsonData.kind || ''}
                      namespace={item.metadata?.namespace}
                      name={item.metadata?.name || ''}
                    />
                  </TableCell>
                  <TableCell>{condition.type}</TableCell>
                  <TableCell>{condition.reason}</TableCell>
                  <TableCell>{condition.message}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </SectionBox>
    </Box>
  );
}

const GRADES: Grade[] = ['A', 'B', 'C', 'D', 'F'];

function GradeBoard({ items }: { items: ListedObject[] }) {
  const theme = useTheme();
  const policies = items
    .filter(item => item.jsonData.kind === 'WAFPolicy')
    .map(item => ({
      namespace: item.metadata?.namespace ?? '',
      name: item.metadata?.name ?? '',
      score: parsePosture(item.jsonData.status),
    }));
  const counts = GRADES.map(grade => ({
    grade,
    count: policies.filter(policy => policy.score?.grade === grade).length,
  }));
  const unscored = policies.filter(policy => !policy.score).length;
  const lowest = policies
    .filter((policy): policy is { namespace: string; name: string; score: PostureScore } =>
      Boolean(policy.score)
    )
    .sort(
      (left, right) => left.score.value - right.score.value || left.name.localeCompare(right.name)
    );
  return (
    <SectionBox title="Posture grades">
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Grades come from status.score. A policy with no score has not been computed yet.
        {unscored > 0
          ? ` ${unscored} ${unscored === 1 ? 'policy has' : 'policies have'} no score.`
          : ''}
      </Typography>
      <Box sx={{ width: '100%', height: 220, mb: 2 }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={counts}>
            <CartesianGrid stroke={theme.palette.divider} />
            <XAxis dataKey="grade" stroke={theme.palette.text.secondary} />
            <YAxis allowDecimals={false} stroke={theme.palette.text.secondary} />
            <Tooltip
              contentStyle={{
                background: theme.palette.background.paper,
                border: `1px solid ${theme.palette.divider}`,
                color: theme.palette.text.primary,
              }}
            />
            <Bar dataKey="count" fill={theme.palette.primary.main} name="Policies" />
          </BarChart>
        </ResponsiveContainer>
      </Box>
      <Typography variant="h6" component="h3" sx={{ mb: 1 }}>
        Lowest scores
      </Typography>
      {lowest.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          No WAFPolicy has a score yet.
        </Typography>
      ) : (
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Policy</TableCell>
              <TableCell>Score</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {lowest.map(policy => (
              <TableRow key={`${policy.namespace}/${policy.name}`}>
                <TableCell>
                  <ObjectLink kind="WAFPolicy" namespace={policy.namespace} name={policy.name} />
                </TableCell>
                <TableCell>
                  <ScoreMark
                    value={policy.score.value}
                    grade={policy.score.grade || gradeFor(policy.score.value)}
                  />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </SectionBox>
  );
}

function CountCard({ kind, count }: { kind: KindInfo; count: number }) {
  return (
    <Paper variant="outlined" sx={{ p: 2 }}>
      <Link routeName={kind.listRoute}>
        <Typography variant="h4" component="p">
          {count}
        </Typography>
        <Typography variant="body2" color="text.secondary">
          {kind.title}
        </Typography>
      </Link>
    </Paper>
  );
}

function recordStatus(item: ListedObject): unknown {
  const status = item.jsonData.status;
  if (!status || typeof status !== 'object') {
    return undefined;
  }
  return (status as { conditions?: Condition[] }).conditions;
}
