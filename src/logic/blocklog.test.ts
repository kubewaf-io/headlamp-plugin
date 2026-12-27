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
  extractJsonObjects,
  isKubeWafLogLine,
  isWafAuditLine,
  logRows,
  matchesScope,
  parseLogText,
  parseSummary,
} from './blocklog';

const TIMESTAMP = '2026-12-10T12:00:00.000000000Z';
const MATCHES = '.980100%2Fnotice%3ATX%3Ascore~921230%2Fwarning%3AREQUEST_URI%7e';

interface BlockFields {
  schema?: string;
  part?: number;
  event?: string;
  action?: string;
  policy?: string;
  policy_kind?: string;
  route?: string;
  host?: string;
  method?: string;
  path?: string;
  client_ip?: string;
  score?: string;
  threshold?: string;
  paranoia?: string;
  request_id?: string;
  matches?: string;
  matches_truncated?: string;
  rules?: { id: string; msg?: string; variable?: string; severity?: string }[];
}

function coreBlock(overrides: BlockFields = {}): BlockFields {
  return {
    schema: 'v2',
    part: 980100,
    event: 'kubewaf.block',
    action: 'deny',
    policy_kind: 'WAFPolicy',
    score: '34',
    threshold: '10',
    paranoia: '4',
    policy: 'shop/storefront',
    route: 'shop/HTTPRoute/api',
    host: 'api.example.com',
    method: 'GET',
    path: '/api/test',
    client_ip: '198.51.100.10',
    request_id: 'req-synth-1',
    matches: MATCHES,
    matches_truncated: '0',
    ...overrides,
  };
}

function escapeJson(json: string): string {
  return json.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

/** Coraza error-log line with escaped kubeWAF JSON repeated in [msg "..."]. */
function corazaWarning(payload: BlockFields, ruleId = '980100'): string {
  const json = JSON.stringify(payload);
  const escaped = escapeJson(json);
  const doubled = escapeJson(escaped);
  return (
    `[client "198.51.100.10"] Coraza: Warning. ${escaped} ` +
    `[file ""] [line "1"] [id "${ruleId}"] [rev ""] [msg "${doubled}"] ` +
    `[data ""] [severity "notice"] [ver ""] [maturity "0"] [accuracy "0"] ` +
    `[hostname "127.0.0.1"] [uri "/api/test"] [unique_id "${payload.request_id ?? 'req-synth-1'}"]`
  );
}

function zapEnvelope(message: string, timestamp = TIMESTAMP): string {
  return `${timestamp} ${JSON.stringify({
    level: 'info',
    ts: 1765400000.1,
    caller: 'coraza/config.go:131',
    msg: message,
    severity: 'notice',
  })}`;
}

describe('plain kubeWAF block lines', () => {
  it('parses an unescaped v2 JSON line', () => {
    const parsed = parseLogText(`${TIMESTAMP} ${JSON.stringify(coreBlock())}`);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].timestamp).toBe(TIMESTAMP);
    expect(parsed[0].summary).toMatchObject({
      schema: 'v2',
      event: 'kubewaf.block',
      action: 'deny',
      policy: 'shop/storefront',
      path: '/api/test',
      host: 'api.example.com',
      clientIp: '198.51.100.10',
      requestId: 'req-synth-1',
    });
    expect(parsed[0].summary.rules[0].id).toBe('921230');
  });

  it('parses a v1 line with a rules array', () => {
    const line = JSON.stringify({
      event: 'kubewaf.detect',
      action: 'detect',
      policy: 'shop/storefront',
      method: 'POST',
      path: '/api/test',
      host: 'api.example.com',
      client_ip: '198.51.100.10',
      request_id: 'req-v1-1',
      rules: [{ id: '921230', msg: 'URI matched', variable: 'REQUEST_URI', severity: 'warning' }],
    });
    const parsed = parseLogText(`${TIMESTAMP} ${line}`);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].summary.event).toBe('kubewaf.detect');
    expect(parsed[0].summary.rules[0]).toMatchObject({
      id: '921230',
      msg: 'URI matched',
      variable: 'REQUEST_URI',
    });
    expect(
      parseSummary({
        event: 'kubewaf.detect',
        action: 'detect',
        policy: 'shop/storefront',
        rules: [{ id: '921230', msg: 'URI matched', variable: 'REQUEST_URI' }],
      }).schema
    ).toBe('v1');
  });

  it('joins unescaped multi-part v2 fragments', () => {
    const core = JSON.stringify({
      schema: 'v2',
      part: 980100,
      event: 'kubewaf.block',
      action: 'deny',
      policy_kind: 'WAFPolicy',
      score: '34',
      threshold: '10',
    });
    const rest = JSON.stringify({
      schema: 'v2',
      part: 980101,
      policy: 'shop/storefront',
      route: 'shop/HTTPRoute/api',
      host: 'api.example.com',
      method: 'GET',
      path: '/api/test',
      client_ip: '198.51.100.10',
      request_id: 'req-synth-parts',
      matches: MATCHES,
    });
    const parsed = parseLogText(`${TIMESTAMP} ${core}\n${TIMESTAMP} ${rest}`);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].summary.policy).toBe('shop/storefront');
    expect(parsed[0].summary.path).toBe('/api/test');
    expect(parsed[0].summary.rules[0].id).toBe('921230');
  });
});

describe('Zap-wrapped Coraza kubeWAF lines', () => {
  it('parses a Zap envelope with escaped kubewaf.block JSON repeated in [msg]', () => {
    const line = zapEnvelope(corazaWarning(coreBlock()));
    expect(line).toContain('"caller":"coraza/config.go:131"');
    expect(line).toContain('kubewaf.block');
    expect(
      extractJsonObjects(line).filter(item => item.value.event === 'kubewaf.block')
    ).toHaveLength(1);

    const parsed = parseLogText(line);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].timestamp).toBe(TIMESTAMP);
    expect(parsed[0].summary).toMatchObject({
      schema: 'v2',
      event: 'kubewaf.block',
      action: 'deny',
      policy: 'shop/storefront',
      route: 'shop/HTTPRoute/api',
      host: 'api.example.com',
      method: 'GET',
      path: '/api/test',
      clientIp: '198.51.100.10',
      score: '34',
      threshold: '10',
      paranoia: '4',
      requestId: 'req-synth-1',
    });
    expect(parsed[0].summary.policy).toBe('shop/storefront');
    expect(parsed[0].summary.path).toBe('/api/test');
    expect(parsed[0].summary.matches).toBe(MATCHES);
    const rows = logRows(parsed);
    expect(rows[0]).toMatchObject({
      ruleId: '921230',
      method: 'GET',
      uri: '/api/test',
      host: 'api.example.com',
      clientIp: '198.51.100.10',
      event: 'kubewaf.block',
    });
  });

  it('parses a Zap envelope with escaped kubewaf.detect JSON', () => {
    const line = zapEnvelope(
      corazaWarning(
        coreBlock({
          event: 'kubewaf.detect',
          action: 'detect',
          request_id: 'req-synth-detect',
        })
      )
    );
    const parsed = parseLogText(line);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].summary.event).toBe('kubewaf.detect');
    expect(parsed[0].summary.action).toBe('detect');
    expect(parsed[0].summary.requestId).toBe('req-synth-detect');
  });

  it('joins multi-part v2 blocks wrapped in Zap envelopes', () => {
    const core = zapEnvelope(
      corazaWarning({
        schema: 'v2',
        part: 980100,
        event: 'kubewaf.block',
        action: 'deny',
        policy_kind: 'WAFPolicy',
        score: '34',
        threshold: '10',
        paranoia: '4',
      }),
      '2026-12-10T12:00:00.000000000Z'
    );
    const continuation = zapEnvelope(
      corazaWarning(
        {
          schema: 'v2',
          part: 980101,
          policy: 'shop/storefront',
          route: 'shop/HTTPRoute/api',
          host: 'api.example.com',
          method: 'GET',
          path: '/api/test',
          client_ip: '198.51.100.10',
          request_id: 'req-synth-parts',
          matches: MATCHES,
          matches_truncated: '0',
        },
        '980101'
      ),
      '2026-12-10T12:00:00.100000000Z'
    );
    const parsed = parseLogText(`${core}\n${continuation}`);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].summary).toMatchObject({
      event: 'kubewaf.block',
      policy: 'shop/storefront',
      path: '/api/test',
      method: 'GET',
      host: 'api.example.com',
      clientIp: '198.51.100.10',
      requestId: 'req-synth-parts',
    });
    expect(parsed[0].summary.policy).not.toContain('shop/storefrontshop/storefront');
    expect(parsed[0].summary.matches).toBe(MATCHES);
  });

  it('parses escaped Coraza JSON even without a Zap envelope', () => {
    const parsed = parseLogText(`${TIMESTAMP} ${corazaWarning(coreBlock())}`);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].summary.event).toBe('kubewaf.block');
    expect(parsed[0].summary.path).toBe('/api/test');
  });

  it('unwraps a message field on an Envoy structured JSON line', () => {
    const payload = JSON.stringify(coreBlock({ request_id: 'req-message-field' }));
    const line = `${TIMESTAMP} ${JSON.stringify({
      level: 'info',
      message: `wasm log ${payload}`,
    })}`;
    const parsed = parseLogText(line);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].summary.requestId).toBe('req-message-field');
  });
});

describe('waf-audit exclusion', () => {
  const auditJson =
    '{"transaction_id":"req-synth-1","unix_timestamp":1765400000,"rule_ids":[921230],"cut":"size","bytes":16000}';

  it('ignores a plain waf-audit record', () => {
    const line = `${TIMESTAMP} waf-audit ${auditJson}`;
    expect(isWafAuditLine(line)).toBe(true);
    expect(isKubeWafLogLine(line)).toBe(true);
    expect(parseLogText(line)).toEqual([]);
  });

  it('ignores a Zap-wrapped waf-audit record', () => {
    const line = zapEnvelope(`waf-audit ${auditJson}`);
    expect(isWafAuditLine(line)).toBe(true);
    expect(parseLogText(line)).toEqual([]);
  });

  it('still parses a block that sits between Zap-wrapped waf-audit lines', () => {
    const block = zapEnvelope(corazaWarning(coreBlock()));
    const audit = zapEnvelope(`waf-audit ${auditJson}`);
    const parsed = parseLogText(`${audit}\n${block}\n${audit}`);
    expect(parsed).toHaveLength(1);
    expect(parsed[0].summary.requestId).toBe('req-synth-1');
  });
});

describe('matchesScope', () => {
  const summary = parseLogText(`${TIMESTAMP} ${JSON.stringify(coreBlock())}`)[0].summary;

  it('keeps a row whose policy matches the WAFPolicy', () => {
    expect(
      matchesScope(summary, {
        policyRef: 'shop/storefront',
        routes: ['shop/checkout'],
        gateways: ['shop/edge'],
      })
    ).toBe(true);
  });

  it('drops a row for a different policy', () => {
    expect(
      matchesScope(summary, {
        policyRef: 'shop/other',
        routes: ['shop/HTTPRoute/api'],
        gateways: ['shop/edge'],
      })
    ).toBe(false);
  });
});
