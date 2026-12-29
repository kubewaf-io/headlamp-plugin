/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import {
  activeLogFilters,
  emptyLogColumnFilters,
  FilterableLogRow,
  filterLogRows,
  hasActiveLogFilters,
  logActionKind,
  rowMatchesLogFilters,
} from './logfilter';

function row(overrides: Partial<FilterableLogRow> = {}): FilterableLogRow {
  return {
    timestamp: '2026-12-10T12:00:00.000000000Z',
    action: 'deny',
    event: 'kubewaf.block',
    ruleId: '920273',
    severity: 'critical',
    message: 'Invalid character in request',
    method: 'GET',
    uri: '/api/test',
    host: 'api.example.com',
    variable: 'ARGS:parent',
    clientIp: '198.51.100.10',
    pod: 'shop/proxy-a',
    ...overrides,
  };
}

const detectRow = row({
  timestamp: '2026-12-10T12:00:01.000000000Z',
  action: 'detect',
  event: 'kubewaf.detect',
  ruleId: '942431',
  severity: 'warning',
  message: 'Restricted SQL Character Anomaly Detection',
  method: 'POST',
  uri: '/api/other',
  variable: 'ARGS:data',
  clientIp: '198.51.100.20',
  pod: 'shop/proxy-b',
});

describe('log column filters', () => {
  const rows = [row(), detectRow];

  it('returns every row when no column filter is set', () => {
    expect(filterLogRows(rows, emptyLogColumnFilters())).toEqual(rows);
    expect(hasActiveLogFilters(emptyLogColumnFilters())).toBe(false);
  });

  it('matches a single column without requiring the others', () => {
    expect(filterLogRows(rows, { rule: '920273' }).map(item => item.ruleId)).toEqual(['920273']);
    expect(filterLogRows(rows, { client: '198.51.100.20' }).map(item => item.clientIp)).toEqual([
      '198.51.100.20',
    ]);
    expect(filterLogRows(rows, { method: 'post' }).map(item => item.method)).toEqual(['POST']);
  });

  it('combines several column filters and keeps only rows that match all of them', () => {
    const matched = filterLogRows(rows, {
      action: 'block',
      severity: 'critical',
      uri: 'api.example.com',
      pod: 'proxy-a',
    });
    expect(matched).toHaveLength(1);
    expect(matched[0].ruleId).toBe('920273');
    expect(
      rowMatchesLogFilters(row(), {
        action: 'block',
        rule: '942431',
      })
    ).toBe(false);
  });

  it('filters the Action column by the displayed block or detect label', () => {
    expect(logActionKind(row())).toBe('block');
    expect(logActionKind(detectRow)).toBe('detect');
    expect(filterLogRows(rows, { action: 'block' })).toEqual([row()]);
    expect(filterLogRows(rows, { action: 'detect' })).toEqual([detectRow]);
    expect(filterLogRows(rows, { action: 'deny' })).toEqual([row()]);
  });

  it('matches URI filters against the host and the path', () => {
    expect(filterLogRows(rows, { uri: 'example.com' })).toHaveLength(2);
    expect(filterLogRows(rows, { uri: '/api/test' }).map(item => item.uri)).toEqual(['/api/test']);
  });

  it('matches Pod filters against the full name and the short name', () => {
    expect(filterLogRows(rows, { pod: 'shop/proxy-b' }).map(item => item.pod)).toEqual([
      'shop/proxy-b',
    ]);
    expect(filterLogRows(rows, { pod: 'proxy-a' }).map(item => item.pod)).toEqual(['shop/proxy-a']);
  });

  it('ignores surrounding whitespace and empty values', () => {
    expect(filterLogRows(rows, { message: '  invalid character  ' })).toEqual([row()]);
    expect(filterLogRows(rows, { time: '   ', rule: '' })).toEqual(rows);
  });

  it('lists active filters in column order so they can be cleared', () => {
    const filters = {
      ...emptyLogColumnFilters(),
      action: 'block',
      rule: '920273',
      client: '198.51.100.10',
    };
    expect(activeLogFilters(filters)).toEqual([
      { column: 'action', label: 'Action', value: 'block' },
      { column: 'rule', label: 'Rule', value: '920273' },
      { column: 'client', label: 'Client', value: '198.51.100.10' },
    ]);
    expect(hasActiveLogFilters(filters)).toBe(true);
  });

  it('applies filters across the full list, not a single page of rows', () => {
    const many = Array.from({ length: 25 }, (_, index) =>
      row({
        ruleId: index === 22 ? '100010' : '920273',
        message: index === 22 ? 'request carries a note header' : 'Invalid character in request',
      })
    );
    const pageSize = 10;
    const firstPage = many.slice(0, pageSize);
    expect(firstPage.some(item => item.ruleId === '100010')).toBe(false);
    expect(filterLogRows(many, { rule: '100010' }).map(item => item.ruleId)).toEqual(['100010']);
  });
});
