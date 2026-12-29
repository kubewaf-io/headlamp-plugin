/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/** Data columns that can be filtered independently. */
export const LOG_FILTER_COLUMNS = [
  'time',
  'action',
  'rule',
  'severity',
  'message',
  'method',
  'uri',
  'variable',
  'client',
  'pod',
] as const;

export type LogFilterColumn = (typeof LOG_FILTER_COLUMNS)[number];

export const LOG_FILTER_LABELS: Record<LogFilterColumn, string> = {
  time: 'Time',
  action: 'Action',
  rule: 'Rule',
  severity: 'Severity',
  message: 'Message',
  method: 'Method',
  uri: 'URI',
  variable: 'Variable',
  client: 'Client',
  pod: 'Pod',
};

export type LogColumnFilters = Record<LogFilterColumn, string>;

export interface FilterableLogRow {
  timestamp?: string;
  action: string;
  event: string;
  ruleId: string;
  severity: string;
  message: string;
  method: string;
  uri: string;
  host: string;
  variable: string;
  clientIp: string;
  pod: string;
}

export interface ActiveLogFilter {
  column: LogFilterColumn;
  label: string;
  value: string;
}

export function emptyLogColumnFilters(): LogColumnFilters {
  return {
    time: '',
    action: '',
    rule: '',
    severity: '',
    message: '',
    method: '',
    uri: '',
    variable: '',
    client: '',
    pod: '',
  };
}

export function logActionKind(row: {
  event: string;
  action: string;
}): 'block' | 'detect' | 'other' {
  if (row.event === 'kubewaf.block' || row.action === 'deny' || row.action === 'block') {
    return 'block';
  }
  if (row.event === 'kubewaf.detect' || row.action === 'detect') {
    return 'detect';
  }
  return 'other';
}

export function podShortName(pod: string): string {
  const slash = pod.lastIndexOf('/');
  return slash >= 0 ? pod.slice(slash + 1) : pod;
}

/** Text a column filter matches against, including values shown in the table. */
export function logColumnText(row: FilterableLogRow, column: LogFilterColumn): string {
  switch (column) {
    case 'time':
      return row.timestamp ?? '';
    case 'action': {
      const kind = logActionKind(row);
      return [kind, row.action, row.event].filter(Boolean).join(' ');
    }
    case 'rule':
      return row.ruleId;
    case 'severity':
      return row.severity;
    case 'message':
      return row.message;
    case 'method':
      return row.method;
    case 'uri':
      return [row.host, row.uri].filter(Boolean).join(' ');
    case 'variable':
      return row.variable;
    case 'client':
      return row.clientIp;
    case 'pod':
      return [row.pod, podShortName(row.pod)].filter(Boolean).join(' ');
    default:
      return '';
  }
}

function normalizedFilter(value: string | undefined): string {
  return (value ?? '').trim().toLowerCase();
}

export function rowMatchesLogFilters(
  row: FilterableLogRow,
  filters: Partial<LogColumnFilters>
): boolean {
  for (const column of LOG_FILTER_COLUMNS) {
    const needle = normalizedFilter(filters[column]);
    if (!needle) {
      continue;
    }
    if (column === 'action' && (needle === 'block' || needle === 'detect' || needle === 'other')) {
      if (logActionKind(row) !== needle) {
        return false;
      }
      continue;
    }
    if (!logColumnText(row, column).toLowerCase().includes(needle)) {
      return false;
    }
  }
  return true;
}

/** Apply every active column filter to the full row list. */
export function filterLogRows<T extends FilterableLogRow>(
  rows: T[],
  filters: Partial<LogColumnFilters>
): T[] {
  return rows.filter(row => rowMatchesLogFilters(row, filters));
}

export function activeLogFilters(filters: Partial<LogColumnFilters>): ActiveLogFilter[] {
  const active: ActiveLogFilter[] = [];
  for (const column of LOG_FILTER_COLUMNS) {
    const value = (filters[column] ?? '').trim();
    if (!value) {
      continue;
    }
    active.push({ column, label: LOG_FILTER_LABELS[column], value });
  }
  return active;
}

export function hasActiveLogFilters(filters: Partial<LogColumnFilters>): boolean {
  return activeLogFilters(filters).length > 0;
}
