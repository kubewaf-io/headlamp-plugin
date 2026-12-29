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
import { ApiProxy, K8s } from '@kinvolk/headlamp-plugin/lib';
import { SectionBox } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Chip,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TablePagination,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { isKubeWafLogLine, LogRow, logRows, matchesScope, parseLogText } from '../logic/blocklog';
import { discoverScope, envoyContainer, ObjectNameRef, selectProxyPods } from '../logic/dataplane';
import {
  dedupeLines,
  formatLogError,
  LOG_POLL_MS,
  newestLogTime,
  podLogPath,
  podLogQuery,
} from '../logic/logfetch';
import {
  activeLogFilters,
  emptyLogColumnFilters,
  filterLogRows,
  hasActiveLogFilters,
  LOG_FILTER_COLUMNS,
  LOG_FILTER_LABELS,
  logActionKind,
  LogColumnFilters,
  LogFilterColumn,
  podShortName,
} from '../logic/logfilter';

const PAGE_SIZE = 10;

const WRAP_CELL = {
  whiteSpace: 'normal',
  wordBreak: 'normal',
  overflowWrap: 'normal',
} as const;

const NOWRAP_CELL = {
  whiteSpace: 'nowrap',
} as const;

interface PodView {
  name: string;
  namespace: string;
  labels: Record<string, string>;
  containers: string[];
}

interface ViewRow extends LogRow {
  pod: string;
}

export function LogPanel({
  policyNamespace,
  policyName,
  targetRefs,
  proxyNamespace,
  proxyName,
  gatewayName,
  onCreateExclusion,
}: {
  policyNamespace: string;
  policyName: string;
  targetRefs: unknown;
  proxyNamespace?: string;
  proxyName?: string;
  gatewayName?: string;
  onCreateExclusion: (row: LogRow) => void;
}) {
  const [pods, podError] = K8s.ResourceClasses.Pod.useList();
  const [routes, routeError] = K8s.ResourceClasses.HTTPRoute.useList();
  const [gateways, gatewayError] = K8s.ResourceClasses.Gateway.useList();
  const [tailLines, setTailLines] = useState(200);
  const [sinceSeconds, setSinceSeconds] = useState(0);
  const [live, setLive] = useState(true);
  const [refreshToken, setRefreshToken] = useState(0);
  const [columnFilters, setColumnFilters] = useState<LogColumnFilters>(emptyLogColumnFilters);
  const [draftColumn, setDraftColumn] = useState<LogFilterColumn | ''>('');
  const [draftValue, setDraftValue] = useState('');
  const [page, setPage] = useState(0);
  const [expanded, setExpanded] = useState('');
  const [hideNoise, setHideNoise] = useState(true);
  const [rawQuery, setRawQuery] = useState('');
  const [lines, setLines] = useState<Record<string, string>>({});
  const [logError, setLogError] = useState('');
  const [updated, setUpdated] = useState<Date | null>(null);

  const podViews = useMemo(() => (pods ?? []).map(asPodView), [pods]);
  const discovery = useMemo(
    () =>
      discoverScope(
        policyNamespace,
        asRefs(targetRefs),
        (routes ?? []).map(route => ({
          name: route.metadata?.name ?? '',
          namespace: route.metadata?.namespace ?? '',
          parentRefs: parentRefsOf(route.jsonData),
        })),
        (gateways ?? []).map(gateway => ({
          name: gateway.metadata?.name ?? '',
          namespace: gateway.metadata?.namespace ?? '',
          gatewayClassName: gatewayClassOf(gateway.jsonData),
        }))
      ),
    [gateways, policyNamespace, routes, targetRefs]
  );
  const selected = useMemo(
    () =>
      selectProxyPods(podViews, discovery, proxyNamespace, proxyName, {
        policyNamespace,
        gatewayName,
      }),
    [discovery, gatewayName, podViews, policyNamespace, proxyName, proxyNamespace]
  );
  const fetchKey = selected.pods
    .map(pod => `${pod.namespace}/${pod.name}:${envoyContainer(pod.containers)}`)
    .join(',');
  const podsRef = useRef(selected.pods);
  podsRef.current = selected.pods;

  useEffect(() => {
    if (!fetchKey) {
      setLines({});
      setLogError('');
      return undefined;
    }
    let stopped = false;
    let timer = 0;
    const seen = new Map<string, Set<string>>();
    const sinceByPod = new Map<string, string>();
    async function tick(first: boolean) {
      const errors: string[] = [];
      const incoming: Record<string, string> = {};
      await Promise.all(
        podsRef.current.map(async pod => {
          const id = `${pod.namespace}/${pod.name}`;
          const container = envoyContainer(pod.containers);
          if (!container) {
            errors.push(`${id}: the pod has no container.`);
            return;
          }
          const sinceTime = sinceByPod.get(id);
          try {
            const text = await readPodLog(
              pod.namespace,
              pod.name,
              podLogQuery({
                container,
                tailLines: sinceTime ? undefined : tailLines,
                sinceSeconds: !sinceTime && sinceSeconds ? sinceSeconds : undefined,
                sinceTime,
              })
            );
            const previous = seen.get(id) ?? new Set<string>();
            const result = dedupeLines(previous, text);
            seen.set(id, result.seen);
            const newest = newestLogTime(result.fresh.length > 0 ? result.fresh : [...result.seen]);
            if (newest) {
              sinceByPod.set(id, newest);
            }
            incoming[id] = result.fresh.join('\n');
          } catch (error) {
            errors.push(formatLogError(id, error));
          }
        })
      );
      if (stopped) {
        return;
      }
      setLines(current => {
        if (first) {
          return incoming;
        }
        const merged = { ...current };
        for (const [id, text] of Object.entries(incoming)) {
          merged[id] = [merged[id], text].filter(Boolean).join('\n');
        }
        return merged;
      });
      setLogError(errors.join('\n'));
      setUpdated(new Date());
      if (live) {
        timer = window.setTimeout(() => {
          void tick(false);
        }, LOG_POLL_MS);
      }
    }

    void tick(true);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [fetchKey, live, refreshToken, sinceSeconds, tailLines]);

  const scope = useMemo(
    () => ({
      policyRef: `${policyNamespace}/${policyName}`,
      routes: discovery.routes.map(route => `${route.namespace}/${route.name}`),
      gateways: discovery.gateways.map(gateway => `${gateway.namespace}/${gateway.name}`),
    }),
    [discovery.gateways, discovery.routes, policyName, policyNamespace]
  );
  const rows = useMemo(() => {
    const found: ViewRow[] = [];
    for (const [pod, text] of Object.entries(lines)) {
      for (const row of logRows(parseLogText(text))) {
        if (!matchesScope(row.summary, scope)) {
          continue;
        }
        found.push({ ...row, pod, key: `${pod}:${row.key}` });
      }
    }
    return found.sort((left, right) => (right.timestamp ?? '').localeCompare(left.timestamp ?? ''));
  }, [lines, scope]);
  const filtered = useMemo(() => filterLogRows(rows, columnFilters), [columnFilters, rows]);
  const pageRows = filtered.slice(page * PAGE_SIZE, page * PAGE_SIZE + PAGE_SIZE);
  const activeFilters = activeLogFilters(columnFilters);
  const rawText = Object.entries(lines)
    .flatMap(([pod, text]) =>
      text
        .split(/\n/)
        .filter(Boolean)
        .map(line => `${pod} ${line}`)
    )
    .filter(line => {
      if (hideNoise && !isKubeWafLogLine(line)) {
        return false;
      }
      return line.toLowerCase().includes(rawQuery.trim().toLowerCase());
    })
    .join('\n');
  const gatewayApiNote =
    routeError || gatewayError
      ? 'Gateway or HTTPRoute could not be listed, so parent Gateways and GatewayClass were not read. Direct Gateway targetRefs are still used.'
      : '';

  function setColumnFilter(column: LogFilterColumn, value: string) {
    setColumnFilters(current => ({ ...current, [column]: value }));
    setPage(0);
  }

  function clearColumnFilter(column: LogFilterColumn) {
    setColumnFilter(column, '');
  }

  function clearAllFilters() {
    setColumnFilters(emptyLogColumnFilters());
    setDraftValue('');
    setPage(0);
  }

  function addDraftFilter() {
    const value = draftValue.trim();
    if (!draftColumn || !value) {
      return;
    }
    setColumnFilter(draftColumn, value);
    setDraftValue('');
  }

  return (
    <SectionBox title="Data-plane logs">
      {podError && <Alert severity="warning">{podError.message}</Alert>}
      {gatewayApiNote && selected.pods.length === 0 && (
        <Alert severity="info" sx={{ mb: 1 }}>
          {gatewayApiNote}
        </Alert>
      )}
      {selected.pods.length === 0 && (
        <Alert severity="info" sx={{ mb: 2 }}>
          {selected.notes.join(' ')}
        </Alert>
      )}
      <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center', mb: 1 }}>
        <FormControl size="small" sx={{ minWidth: 110 }}>
          <InputLabel id="kubewaf-tail">Tail</InputLabel>
          <Select
            labelId="kubewaf-tail"
            label="Tail"
            value={String(tailLines)}
            onChange={event => setTailLines(Number(event.target.value))}
          >
            <MenuItem value="100">100</MenuItem>
            <MenuItem value="200">200</MenuItem>
            <MenuItem value="1000">1000</MenuItem>
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 130 }}>
          <InputLabel id="kubewaf-since">Since</InputLabel>
          <Select
            labelId="kubewaf-since"
            label="Since"
            value={String(sinceSeconds)}
            onChange={event => setSinceSeconds(Number(event.target.value))}
          >
            <MenuItem value="0">Tail only</MenuItem>
            <MenuItem value="300">5 minutes</MenuItem>
            <MenuItem value="900">15 minutes</MenuItem>
            <MenuItem value="3600">1 hour</MenuItem>
          </Select>
        </FormControl>
        <FormControlLabel
          control={<Switch checked={live} onChange={event => setLive(event.target.checked)} />}
          label="Live"
        />
        <Button variant="outlined" onClick={() => setRefreshToken(token => token + 1)}>
          Refresh
        </Button>
        <Typography variant="caption" color="text.secondary">
          {updated ? `Updated ${updated.toLocaleTimeString()}` : 'Not loaded'}
          {live ? '. Live polling.' : '. Live is off.'}
        </Typography>
        <FormControl size="small" sx={{ minWidth: 140 }}>
          <InputLabel id="kubewaf-filter-column" shrink>
            Filter column
          </InputLabel>
          <Select
            labelId="kubewaf-filter-column"
            label="Filter column"
            displayEmpty
            notched
            value={draftColumn}
            inputProps={{ 'aria-label': 'Filter column' }}
            onChange={event => {
              setDraftColumn(event.target.value as LogFilterColumn | '');
              setDraftValue('');
            }}
          >
            <MenuItem value="">
              <em>Choose column</em>
            </MenuItem>
            {LOG_FILTER_COLUMNS.map(column => (
              <MenuItem key={column} value={column}>
                {LOG_FILTER_LABELS[column]}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        {draftColumn === 'action' ? (
          <FormControl size="small" sx={{ minWidth: 120 }}>
            <InputLabel id="kubewaf-filter-value" shrink>
              Value
            </InputLabel>
            <Select
              labelId="kubewaf-filter-value"
              label="Value"
              displayEmpty
              notched
              value={draftValue}
              inputProps={{ 'aria-label': 'Filter value' }}
              onChange={event => setDraftValue(event.target.value)}
            >
              <MenuItem value="">
                <em>Choose value</em>
              </MenuItem>
              <MenuItem value="block">Block</MenuItem>
              <MenuItem value="detect">Detect</MenuItem>
            </Select>
          </FormControl>
        ) : (
          <TextField
            size="small"
            label="Value"
            value={draftValue}
            disabled={!draftColumn}
            placeholder={draftColumn ? LOG_FILTER_LABELS[draftColumn] : 'Pick a column first'}
            inputProps={{ 'aria-label': 'Filter value' }}
            onChange={event => setDraftValue(event.target.value)}
            onKeyDown={event => {
              if (event.key === 'Enter') {
                event.preventDefault();
                addDraftFilter();
              }
            }}
            sx={{ minWidth: 180 }}
          />
        )}
        <Button
          variant="outlined"
          disabled={!draftColumn || !draftValue.trim()}
          onClick={addDraftFilter}
        >
          Add filter
        </Button>
      </Box>
      {logError && (
        <Alert severity="error" sx={{ mb: 1, whiteSpace: 'pre-wrap' }}>
          {logError}
        </Alert>
      )}
      {hasActiveLogFilters(columnFilters) && (
        <Box
          sx={{
            display: 'flex',
            gap: 0.75,
            flexWrap: 'wrap',
            alignItems: 'center',
            mb: 1,
          }}
        >
          {activeFilters.map(filter => (
            <Chip
              key={filter.column}
              size="small"
              color="primary"
              variant="outlined"
              label={`${filter.label}: ${filter.value}`}
              onDelete={() => clearColumnFilter(filter.column)}
            />
          ))}
          <Button size="small" onClick={clearAllFilters}>
            Clear filters
          </Button>
        </Box>
      )}
      <TableContainer sx={{ width: '100%' }}>
        <Table
          size="small"
          sx={{
            width: '100%',
            '& .MuiTableCell-root': { px: 1, py: 0.75 },
          }}
        >
          <TableHead>
            <TableRow>
              {LOG_FILTER_COLUMNS.map(column => (
                <TableCell key={column}>{LOG_FILTER_LABELS[column]}</TableCell>
              ))}
              <TableCell />
            </TableRow>
          </TableHead>
          <TableBody>
            {pageRows.length === 0 && (
              <TableRow>
                <TableCell colSpan={11}>
                  {rows.length === 0
                    ? 'No kubeWAF block or detect lines in this tail.'
                    : 'No rows match the current column filters.'}
                </TableCell>
              </TableRow>
            )}
            {pageRows.map(row => (
              <Fragment key={row.key}>
                <TableRow
                  hover
                  onClick={() => setExpanded(value => (value === row.key ? '' : row.key))}
                >
                  <TableCell sx={NOWRAP_CELL}>{row.timestamp || ''}</TableCell>
                  <TableCell>
                    <ActionChip event={row.event} action={row.action} />
                  </TableCell>
                  <TableCell sx={NOWRAP_CELL}>{row.ruleId}</TableCell>
                  <TableCell sx={NOWRAP_CELL}>{row.severity}</TableCell>
                  <TableCell sx={{ ...WRAP_CELL, minWidth: 220, width: '26%' }}>
                    {row.message || '—'}
                  </TableCell>
                  <TableCell sx={NOWRAP_CELL}>{row.method}</TableCell>
                  <TableCell sx={{ ...WRAP_CELL, minWidth: 172 }}>
                    {row.host ? <Box sx={NOWRAP_CELL}>{row.host}</Box> : null}
                    {row.uri ? <Box sx={NOWRAP_CELL}>{row.uri}</Box> : null}
                  </TableCell>
                  <TableCell sx={{ ...WRAP_CELL, minWidth: 140 }}>
                    <BreakText text={row.variable} seps=":_" />
                  </TableCell>
                  <TableCell sx={NOWRAP_CELL}>{row.clientIp}</TableCell>
                  <TableCell sx={NOWRAP_CELL}>
                    <Tooltip title={row.pod}>
                      <Box
                        sx={{
                          maxWidth: 188,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {podShortName(row.pod)}
                      </Box>
                    </Tooltip>
                  </TableCell>
                  <TableCell sx={{ ...NOWRAP_CELL, width: 148 }}>
                    <Button
                      size="small"
                      variant="outlined"
                      disabled={!row.ruleId}
                      onClick={event => {
                        event.stopPropagation();
                        onCreateExclusion(row);
                      }}
                    >
                      Create exclusion
                    </Button>
                  </TableCell>
                </TableRow>
                {expanded === row.key && (
                  <TableRow key={`${row.key}-json`}>
                    <TableCell colSpan={11}>
                      <Box
                        component="pre"
                        sx={{
                          m: 0,
                          fontFamily: 'monospace',
                          fontSize: '0.8rem',
                          whiteSpace: 'pre-wrap',
                        }}
                      >
                        {JSON.stringify(row.summary, null, 2)}
                      </Box>
                    </TableCell>
                  </TableRow>
                )}
              </Fragment>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
      <TablePagination
        component="div"
        count={filtered.length}
        page={page}
        onPageChange={(_event, next) => setPage(next)}
        rowsPerPage={PAGE_SIZE}
        rowsPerPageOptions={[PAGE_SIZE]}
      />
      <Accordion>
        <AccordionSummary expandIcon={<Icon icon="mdi:chevron-down" />}>
          <Typography>Raw proxy log</Typography>
        </AccordionSummary>
        <AccordionDetails>
          <Box sx={{ display: 'flex', gap: 2, alignItems: 'center', mb: 1 }}>
            <TextField
              size="small"
              label="Filter raw lines"
              value={rawQuery}
              onChange={event => setRawQuery(event.target.value)}
            />
            <FormControlLabel
              control={
                <Switch
                  checked={hideNoise}
                  onChange={event => setHideNoise(event.target.checked)}
                />
              }
              label="Hide lines without kubeWAF"
            />
          </Box>
          <Box
            component="pre"
            sx={{
              m: 0,
              p: 1.5,
              maxHeight: 240,
              overflow: 'auto',
              border: 1,
              borderColor: 'divider',
              borderRadius: 1,
              fontFamily: 'monospace',
              fontSize: '0.8rem',
              whiteSpace: 'pre-wrap',
            }}
          >
            {rawText || 'No raw lines.'}
          </Box>
        </AccordionDetails>
      </Accordion>
    </SectionBox>
  );
}

function BreakText({ text, seps }: { text: string; seps: string }) {
  if (!text) {
    return null;
  }
  const parts = text.split(new RegExp(`([${seps.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}])`));
  return (
    <>
      {parts.map((part, index) => (
        <Fragment key={`${part}-${index}`}>
          {part}
          {part.length === 1 && seps.includes(part) ? <wbr /> : null}
        </Fragment>
      ))}
    </>
  );
}

function ActionChip({ event, action }: { event: string; action: string }) {
  const kind = logActionKind({ event, action });
  const label = kind === 'other' ? action || event || 'event' : kind;
  return (
    <Chip
      size="small"
      color={kind === 'block' ? 'error' : kind === 'detect' ? 'warning' : 'default'}
      label={label}
    />
  );
}

function asPodView(pod: {
  metadata?: { name?: string; namespace?: string; labels?: Record<string, string> };
  spec?: { containers?: { name?: string }[] };
  jsonData?: { spec?: { containers?: { name?: string }[] } };
}): PodView {
  const containers = pod.spec?.containers ?? pod.jsonData?.spec?.containers ?? [];
  return {
    name: pod.metadata?.name ?? '',
    namespace: pod.metadata?.namespace ?? '',
    labels: pod.metadata?.labels ?? {},
    containers: containers.map(container => container.name || '').filter(Boolean),
  };
}

function asRefs(value: unknown): ObjectNameRef[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map(item => {
    const record = item && typeof item === 'object' ? (item as Record<string, unknown>) : {};
    return {
      kind: typeof record.kind === 'string' ? record.kind : '',
      name: typeof record.name === 'string' ? record.name : '',
      namespace: typeof record.namespace === 'string' ? record.namespace : '',
    };
  });
}

function parentRefsOf(body: unknown): ObjectNameRef[] {
  const spec =
    body && typeof body === 'object' && 'spec' in body
      ? (body as { spec?: { parentRefs?: ObjectNameRef[] } }).spec
      : undefined;
  return Array.isArray(spec?.parentRefs) ? spec.parentRefs : [];
}

function gatewayClassOf(body: unknown): string {
  const spec =
    body && typeof body === 'object' && 'spec' in body
      ? (body as { spec?: { gatewayClassName?: string } }).spec
      : undefined;
  return spec?.gatewayClassName || '';
}

async function readPodLog(
  namespace: string,
  name: string,
  query: Record<string, string>
): Promise<string> {
  const response: unknown = await ApiProxy.request(
    podLogPath(namespace, name),
    { isJSON: false },
    true,
    true,
    query
  );
  if (response && typeof response === 'object' && 'text' in response) {
    const text = await (response as { text: () => Promise<string> }).text();
    return text;
  }
  return typeof response === 'string' ? response : '';
}
