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
  isRequestBodyExceptionReason,
  parseRequestBodyAccessExceptions,
  pathLabel,
  REQUEST_BODY_EXCEPTION_RULE_BASE,
  requestBodyAccessEnabled,
  requestBodyExceptionCapped,
  requestBodyExceptionIndex,
  requestBodyExceptionSummary,
  requestBodyExceptionViews,
} from './requestbody';
import { RequestBodyAccessException, WAFPolicySpec } from './types';

const uploadException: RequestBodyAccessException = {
  reason: 'Large uploads skip body buffering',
  match: {
    paths: [{ exact: '/api/assets' }],
    methods: ['POST'],
  },
};

const policy: WAFPolicySpec = {
  requestBodyAccess: true,
  requestBodyAccessExceptions: [uploadException],
};

describe('request body access exceptions', () => {
  it('defaults request body access to on and reads a typed exception list', () => {
    expect(requestBodyAccessEnabled({})).toBe(true);
    expect(requestBodyAccessEnabled({ requestBodyAccess: true })).toBe(true);
    expect(requestBodyAccessEnabled({ requestBodyAccess: false })).toBe(false);
    expect(parseRequestBodyAccessExceptions(policy as Record<string, unknown>)).toEqual([
      uploadException,
    ]);
  });

  it('labels exact, prefix, and regex paths and compiler rule ids', () => {
    expect(pathLabel({ exact: '/api/assets' })).toBe('exact /api/assets');
    expect(pathLabel({ prefix: '/upload' })).toBe('prefix /upload');
    expect(pathLabel({ regex: '^/files/' })).toBe('regex ^/files/');
    const views = requestBodyExceptionViews({
      requestBodyAccessExceptions: [
        uploadException,
        {
          reason: 'Prefix uploads',
          match: { paths: [{ prefix: '/upload' }, { regex: '^/files/' }], methods: ['PUT'] },
        },
        { reason: 'Any POST', match: { methods: ['POST'] } },
      ],
    });
    expect(views).toHaveLength(3);
    expect(views[0]).toMatchObject({
      index: 0,
      paths: ['exact /api/assets'],
      methods: ['POST'],
      ruleId: REQUEST_BODY_EXCEPTION_RULE_BASE,
    });
    expect(views[1].paths).toEqual(['prefix /upload', 'regex ^/files/']);
    expect(views[1].ruleId).toBe(REQUEST_BODY_EXCEPTION_RULE_BASE + 1);
    expect(views[2]).toMatchObject({ paths: [], methods: ['POST'] });
  });

  it('marks the list as a no-op when request body access is off', () => {
    expect(requestBodyExceptionSummary(policy as Record<string, unknown>)).toBe('1 body exception');
    expect(
      requestBodyExceptionSummary({
        requestBodyAccess: false,
        requestBodyAccessExceptions: [uploadException],
      })
    ).toBe('1 body exception, no-op');
    expect(requestBodyExceptionSummary({})).toBe('');
  });

  it('drops entries that are not objects and keeps a missing match empty', () => {
    expect(
      parseRequestBodyAccessExceptions({
        requestBodyAccessExceptions: [null, 'skip', { reason: 'kept' }],
      })
    ).toEqual([{ reason: 'kept', match: {} }]);
  });

  it('reads operator finding reasons, including a capped deduction', () => {
    const exact =
      'request body access exception 0 disables request body: 8 x exact path 0.5 x methods 0.8 = 3';
    const capped =
      'request body access exception 1 disables request body: 8 x prefix path 0.6 = 5, capped to 3';
    expect(isRequestBodyExceptionReason(exact)).toBe(true);
    expect(requestBodyExceptionIndex(exact)).toBe(0);
    expect(requestBodyExceptionCapped(exact)).toBe(false);
    expect(requestBodyExceptionIndex(capped)).toBe(1);
    expect(requestBodyExceptionCapped(capped)).toBe(true);
    expect(isRequestBodyExceptionReason('request body access')).toBe(false);
  });
});
