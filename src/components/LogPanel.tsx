/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { K8s } from '@kinvolk/headlamp-plugin/lib';
import { SectionBox } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Alert,
  Box,
  Button,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { FormControlLabel, Switch } from '@mui/material';
import { useEffect, useMemo, useRef, useState } from 'react';
import { LogRow, logRows, parseLogText } from '../logic/blocklog';
import { DataPlaneHints, podRole, rankPods } from '../logic/dataplane';

type PodInstance = InstanceType<typeof K8s.ResourceClasses.Pod>;

export function LogPanel({
  hints,
  policyRef,
  onCreateExclusion,
}: {
  hints: DataPlaneHints;
  /** namespace/name. Lines that name another policy are hidden. */
  policyRef?: string;
  onCreateExclusion: (row: LogRow) => void;
}) {
  const [pods, podError] = K8s.ResourceClasses.Pod.useList();
  const ranked = useMemo(
    () =>
      rankPods(
        (pods ?? []).map(pod => ({
          pod,
          name: pod.metadata?.name ?? '',
          namespace: pod.metadata?.namespace ?? '',
          labels: pod.metadata?.labels ?? {},
        })),
        hints
      ).map(item => item.pod),
    [pods, hints]
  );
  const [selectedKey, setSelectedKey] = useState('');
  const [container, setContainer] = useState('');
  const [tailLines, setTailLines] = useState(200);
  const [follow, setFollow] = useState(true);
  const [refreshToken, setRefreshToken] = useState(0);
  const [raw, setRaw] = useState('');
  const [logError, setLogError] = useState('');

  useEffect(() => {
    if (selectedKey || ranked.length === 0) {
      return;
    }
    const first = ranked[0];
    setSelectedKey(`${first.metadata?.namespace}/${first.metadata?.name}`);
  }, [ranked, selectedKey]);

  const selected = ranked.find(
    pod => `${pod.metadata?.namespace}/${pod.metadata?.name}` === selectedKey
  );
  const containerKey = containerNames(selected).join('|');
  const podsRef = useRef(ranked);
  podsRef.current = ranked;
  useEffect(() => {
    if (container || !containerKey) {
      return;
    }
    setContainer(containerKey.split('|')[0]);
  }, [container, containerKey]);

  useEffect(() => {
    const pod = podsRef.current.find(
      item => `${item.metadata?.namespace}/${item.metadata?.name}` === selectedKey
    );
    if (!pod || !container) {
      return undefined;
    }
    setRaw('');
    setLogError('');
    let cancel = () => {};
    try {
      cancel = pod.getLogs(
        container,
        result => {
          setRaw(result.logs.join(''));
        },
        { tailLines, showTimestamps: true, follow, prettifyLogs: false }
      );
    } catch (error) {
      setLogError(error instanceof Error ? error.message : 'Unable to read pod logs');
    }
    return () => {
      cancel();
    };
  }, [selectedKey, container, tailLines, follow, refreshToken, ranked.length]);

  const visibleRaw = useMemo(() => rawForPolicy(raw, policyRef), [raw, policyRef]);
  const rows = useMemo(() => {
    const parsed = logRows(parseLogText(visibleRaw));
    if (!policyRef) {
      return parsed;
    }
    return parsed.filter(row => !row.policy || row.policy === policyRef);
  }, [visibleRaw, policyRef]);
  const hintKey = `${hints.proxyNamespace ?? ''}:${hints.gateways.join(',')}`;

  return (
    <SectionBox title="Data-plane logs">
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Block and detect lines are JSON objects written by the Composer module in the Envoy proxy.
        event is kubewaf.block or kubewaf.detect. A v2 line may be split into part objects; those
        parts are joined before the table is built. The message column shows the rule message when
        the line has one, and the severity when the SecLang summary does not include a message.
      </Typography>
      {podError && <Alert severity="warning">{podError.message}</Alert>}
      {ranked.length === 0 && !podError && (
        <Alert severity="info" sx={{ mb: 2 }}>
          No Envoy proxy pods or kubeWAF operator pods are visible. Proxy pods are selected by
          app.kubernetes.io/name=envoy, app.kubernetes.io/component=proxy, or
          gateway.envoyproxy.io/owning-gateway-name. The policy status fields envoyProxyNamespace
          and envoyProxyName are preferred when the controller has set them.
        </Alert>
      )}
      <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', mb: 2 }}>
        <FormControl size="small" sx={{ minWidth: 280 }}>
          <InputLabel id="kubewaf-pod-label">Pod</InputLabel>
          <Select
            labelId="kubewaf-pod-label"
            label="Pod"
            value={selectedKey}
            onChange={event => {
              setSelectedKey(event.target.value);
              setContainer('');
            }}
          >
            {ranked.map(pod => {
              const key = `${pod.metadata?.namespace}/${pod.metadata?.name}`;
              const role = podRole(
                {
                  name: pod.metadata?.name ?? '',
                  namespace: pod.metadata?.namespace ?? '',
                  labels: pod.metadata?.labels ?? {},
                },
                hints
              );
              return (
                <MenuItem key={key} value={key}>
                  {role === 'operator' ? 'Operator' : 'Proxy'} {key}
                </MenuItem>
              );
            })}
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 160 }}>
          <InputLabel id="kubewaf-container-label">Container</InputLabel>
          <Select
            labelId="kubewaf-container-label"
            label="Container"
            value={container}
            onChange={event => setContainer(event.target.value)}
          >
            {containerKey
              .split('|')
              .filter(Boolean)
              .map(name => (
                <MenuItem key={name} value={name}>
                  {name}
                </MenuItem>
              ))}
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 120 }}>
          <InputLabel id="kubewaf-tail-label">Tail</InputLabel>
          <Select
            labelId="kubewaf-tail-label"
            label="Tail"
            value={String(tailLines)}
            onChange={event => setTailLines(Number(event.target.value))}
          >
            <MenuItem value="100">100</MenuItem>
            <MenuItem value="200">200</MenuItem>
            <MenuItem value="1000">1000</MenuItem>
          </Select>
        </FormControl>
        <FormControlLabel
          control={<Switch checked={follow} onChange={event => setFollow(event.target.checked)} />}
          label="Follow"
        />
        <Button variant="outlined" onClick={() => setRefreshToken(token => token + 1)}>
          Refresh
        </Button>
      </Box>
      <Typography variant="caption" color="text.secondary">
        {follow ? 'Following the log stream.' : 'Follow is off.'} Scope key {hintKey}.
      </Typography>
      {logError && <Alert severity="error">{logError}</Alert>}
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>Time</TableCell>
            <TableCell>Rule</TableCell>
            <TableCell>Message</TableCell>
            <TableCell>Method</TableCell>
            <TableCell>URI</TableCell>
            <TableCell>Variable</TableCell>
            <TableCell>Action</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {rows.length === 0 && (
            <TableRow>
              <TableCell colSpan={7}>No kubeWAF block or detect lines in this tail.</TableCell>
            </TableRow>
          )}
          {rows.map(row => (
            <TableRow key={row.key}>
              <TableCell>{row.timestamp || ''}</TableCell>
              <TableCell>{row.ruleId}</TableCell>
              <TableCell>{row.message}</TableCell>
              <TableCell>{row.method}</TableCell>
              <TableCell>{row.uri}</TableCell>
              <TableCell>{row.variable}</TableCell>
              <TableCell>
                <Button
                  size="small"
                  variant="outlined"
                  disabled={!row.ruleId}
                  onClick={() => onCreateExclusion(row)}
                >
                  Create exclusion
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {visibleRaw && (
        <Box
          component="pre"
          sx={{
            mt: 2,
            p: 1.5,
            maxHeight: 220,
            overflow: 'auto',
            border: 1,
            borderColor: 'divider',
            borderRadius: 1,
            fontFamily: 'inherit',
            whiteSpace: 'pre-wrap',
          }}
        >
          {visibleRaw.slice(-4000)}
        </Box>
      )}
    </SectionBox>
  );
}

function rawForPolicy(raw: string, policyRef?: string): string {
  if (!policyRef) {
    return raw;
  }
  return raw
    .split(/\n/)
    .filter(line => {
      const named = line.match(/"policy":"([^"]*)"/);
      return !named || named[1] === policyRef;
    })
    .join('\n');
}

function containerNames(pod: PodInstance | undefined): string[] {
  const containers = pod?.spec?.containers ?? [];
  return containers.map(container => container.name).filter(Boolean);
}
