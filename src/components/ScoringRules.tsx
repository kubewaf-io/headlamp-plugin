/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { SectionBox, StatusLabel } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Box,
  FormControlLabel,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TableSortLabel,
  TextField,
  Typography,
} from '@mui/material';
import { useMemo, useState } from 'react';
import {
  PostureScore,
  ResolvedRef,
  ScoreResource,
  ScoringRule,
  scoringRules,
} from '../logic/posture';
import { ObjectLink } from './common';

export function ScoringRules({
  score,
  resolved,
  policy,
}: {
  score?: PostureScore;
  resolved: ResolvedRef[];
  policy: ScoreResource;
}) {
  const [query, setQuery] = useState('');
  const [lostOnly, setLostOnly] = useState(false);
  const [desc, setDesc] = useState(true);
  const rules = useMemo(
    () => (score ? scoringRules(score.findings, resolved, policy) : []),
    [score, resolved, policy]
  );
  const visible = rules
    .filter(rule => (lostOnly ? rule.lost > 0 : true))
    .filter(rule => {
      const text = `${rule.name} ${rule.reason} ${rule.hint}`.toLowerCase();
      return text.includes(query.trim().toLowerCase());
    })
    .sort(
      (left, right) =>
        (desc ? right.lost - left.lost : left.lost - right.lost) ||
        left.name.localeCompare(right.name)
    );

  return (
    <SectionBox title="Scoring rules">
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Each posture rule shows the points the operator recorded against the maximum in its weight
        table. A missing line means those points were not awarded. Other findings are deductions or
        notes. Points lost is the gap to the maximum, or the size of a deduction.
      </Typography>
      {!score && (
        <Typography variant="body2">No scoring rules yet. status.score is not set.</Typography>
      )}
      {score && (
        <>
          <Box sx={{ display: 'flex', gap: 2, alignItems: 'center', flexWrap: 'wrap', mb: 2 }}>
            <TextField
              size="small"
              label="Filter"
              value={query}
              onChange={event => setQuery(event.target.value)}
            />
            <FormControlLabel
              control={
                <Switch checked={lostOnly} onChange={event => setLostOnly(event.target.checked)} />
              }
              label="Points lost only"
            />
          </Box>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Rule</TableCell>
                <TableCell>Resource</TableCell>
                <TableCell>Earned</TableCell>
                <TableCell>Possible</TableCell>
                <TableCell sortDirection={desc ? 'desc' : 'asc'}>
                  <TableSortLabel
                    active
                    direction={desc ? 'desc' : 'asc'}
                    onClick={() => setDesc(value => !value)}
                  >
                    Points lost
                  </TableSortLabel>
                </TableCell>
                <TableCell>State</TableCell>
                <TableCell>Finding</TableCell>
                <TableCell>How to improve</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {visible.map(rule => (
                <TableRow key={rule.id}>
                  <TableCell>
                    {rule.name}
                    {rule.ruleId ? ` ${rule.ruleId}` : ''}
                  </TableCell>
                  <TableCell>
                    {rule.resource ? (
                      <ObjectLink
                        kind={rule.resource.kind}
                        namespace={rule.resource.namespace}
                        name={rule.resource.name}
                      />
                    ) : (
                      '—'
                    )}
                  </TableCell>
                  <TableCell>
                    <EarnedBar earned={rule.earned} possible={rule.possible} />
                  </TableCell>
                  <TableCell>{rule.possible}</TableCell>
                  <TableCell>{rule.lost}</TableCell>
                  <TableCell>
                    <StatusLabel status={ruleState(rule).tone}>{ruleState(rule).label}</StatusLabel>
                  </TableCell>
                  <TableCell>{rule.reason || '—'}</TableCell>
                  <TableCell>{rule.hint}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}
    </SectionBox>
  );
}

function ruleState(rule: ScoringRule): { tone: 'success' | 'error' | ''; label: string } {
  if (rule.noted) {
    return { tone: '', label: 'Noted' };
  }
  if (rule.passed) {
    return { tone: 'success', label: 'Pass' };
  }
  return { tone: 'error', label: 'Fail' };
}

function EarnedBar({ earned, possible }: { earned: number; possible: number }) {
  if (possible <= 0) {
    return (
      <Typography variant="caption" color={earned < 0 ? 'error.main' : 'text.secondary'}>
        {earned}
      </Typography>
    );
  }
  const width = Math.max(0, Math.min(100, (earned / possible) * 100));
  return (
    <Box sx={{ minWidth: 96 }}>
      <Typography variant="caption">
        {earned} / {possible}
      </Typography>
      <Box sx={{ height: 6, bgcolor: 'action.hover', borderRadius: 1 }} aria-hidden>
        <Box
          sx={{
            width: `${width}%`,
            height: '100%',
            bgcolor: earned === possible ? 'success.main' : 'warning.main',
            borderRadius: 1,
          }}
        />
      </Box>
    </Box>
  );
}
