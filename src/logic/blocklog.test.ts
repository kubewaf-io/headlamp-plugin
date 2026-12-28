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
  decodeMatches,
  extractJsonObjects,
  isKubeWafLogLine,
  isWafAuditLine,
  lineTimestamp,
  logRows,
  matchesScope,
  parseCorazaRuleMessages,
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
  scores?: { pl1?: string; pl2?: string; pl3?: string; pl4?: string };
  families?: {
    sqli?: string;
    xss?: string;
    rfi?: string;
    lfi?: string;
    rce?: string;
    php?: string;
    protocol?: string;
    session?: string;
  };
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

  it('keeps a row whose log policy uses the compiler p- object name', () => {
    const prefixed = parseLogText(
      `${TIMESTAMP} ${JSON.stringify(coreBlock({ policy: 'shop/p-storefront' }))}`
    )[0].summary;
    expect(
      matchesScope(prefixed, {
        policyRef: 'shop/storefront',
        routes: ['shop/checkout'],
        gateways: ['shop/edge'],
      })
    ).toBe(true);
    expect(
      matchesScope(prefixed, {
        policyRef: 'shop/other',
        routes: ['shop/HTTPRoute/api'],
        gateways: ['shop/edge'],
      })
    ).toBe(false);
  });
});

describe('schema v2 request fields', () => {
  it('joins Zap parts, decodes url-encoded request fields, and keeps scores', () => {
    const core = zapEnvelope(
      corazaWarning({
        schema: 'v2',
        part: 980100,
        event: 'kubewaf.block',
        action: 'deny',
        policy_kind: 'WAFPolicy',
        score: '43',
        threshold: '10',
        paranoia: '4',
        matches_truncated: '0',
      }),
      ''
    ).trim();
    const scores = zapEnvelope(
      corazaWarning(
        {
          schema: 'v2',
          part: 980120,
          scores: { pl1: '0', pl2: '14', pl3: '8', pl4: '21' },
        },
        '980120'
      ),
      ''
    ).trim();
    const families = zapEnvelope(
      corazaWarning(
        {
          schema: 'v2',
          part: 980121,
          families: {
            sqli: '14',
            xss: '0',
            rfi: '0',
            lfi: '0',
            rce: '0',
            php: '0',
            protocol: '0',
            session: '0',
          },
        },
        '980121'
      ),
      ''
    ).trim();
    const policy = zapEnvelope(
      corazaWarning({ schema: 'v2', part: 980122, policy: 'shop/p-storefront' }, '980122'),
      ''
    ).trim();
    const route = zapEnvelope(
      corazaWarning({ schema: 'v2', part: 980123, route: 'shop/HTTPRoute/api' }, '980123'),
      ''
    ).trim();
    const host = zapEnvelope(
      corazaWarning({ schema: 'v2', part: 980124, host: 'api%2eexample%2ecom' }, '980124'),
      ''
    ).trim();
    const method = zapEnvelope(
      corazaWarning({ schema: 'v2', part: 980128, method: 'GET' }, '980128'),
      ''
    ).trim();
    const path = zapEnvelope(
      corazaWarning({ schema: 'v2', part: 980132, path: '%2fapi%2ftest' }, '980132'),
      ''
    ).trim();
    const client = zapEnvelope(
      corazaWarning({ schema: 'v2', part: 980136, client_ip: '198%2e51%2e100%2e10' }, '980136'),
      ''
    ).trim();
    const requestId = zapEnvelope(
      corazaWarning({ schema: 'v2', part: 980140, request_id: 'req%2dsynth%2d1' }, '980140'),
      ''
    ).trim();
    const matches = zapEnvelope(
      corazaWarning({ schema: 'v2', part: 980144, matches: MATCHES }, '980144'),
      ''
    ).trim();

    const parsed = parseLogText(
      [core, scores, families, policy, route, host, method, path, client, requestId, matches].join(
        '\n'
      )
    );
    expect(parsed).toHaveLength(1);
    expect(parsed[0].timestamp).toBe(new Date(1765400000.1 * 1000).toISOString());
    expect(parsed[0].summary).toMatchObject({
      schema: 'v2',
      event: 'kubewaf.block',
      action: 'deny',
      policy: 'shop/p-storefront',
      route: 'shop/HTTPRoute/api',
      host: 'api.example.com',
      method: 'GET',
      path: '/api/test',
      clientIp: '198.51.100.10',
      score: '43',
      threshold: '10',
      paranoia: '4',
      requestId: 'req-synth-1',
      scores: { pl1: '0', pl2: '14', pl3: '8', pl4: '21' },
      families: { sqli: '14', xss: '0', protocol: '0' },
    });
    expect(parsed[0].summary.rules[0].id).toBe('921230');
    expect(isKubeWafLogLine(scores)).toBe(true);
    expect(lineTimestamp(core)).toBe(new Date(1765400000.1 * 1000).toISOString());
  });
});

describe('rule messages', () => {
  const MATCHES_NO_MSG =
    '.921230%2Fwarning%3AREQUEST_HEADERS%3Arange~920170%2Fcritical%3AREQUEST_METHOD%7e';

  function crsWarning(ruleId: string, message: string, uniqueId: string): string {
    return (
      `[client "198.51.100.10"] Coraza: Warning. ${message} [file ""] [line "1"] ` +
      `[id "${ruleId}"] [rev ""] [msg "${message}"] [data ""] [severity "warning"] ` +
      `[ver ""] [maturity "0"] [accuracy "0"] [hostname "api.example.com"] ` +
      `[uri "/api/test"] [unique_id "${uniqueId}"]`
    );
  }

  it('decodes schema v2 match ids, severity, and variables and fills CRS messages as a fallback', () => {
    expect(decodeMatches(MATCHES_NO_MSG)).toEqual([
      { id: '921230', severity: 'warning', variable: 'REQUEST_HEADERS:range' },
      { id: '920170', severity: 'critical', variable: 'REQUEST_METHOD' },
    ]);
    const parsed = parseLogText(
      `${TIMESTAMP} ${JSON.stringify(coreBlock({ matches: MATCHES_NO_MSG }))}`
    );
    const rows = logRows(parsed);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      ruleId: '921230',
      severity: 'warning',
      variable: 'REQUEST_HEADERS:range',
      message: 'HTTP Range Header detected',
    });
    expect(rows[1]).toMatchObject({
      ruleId: '920170',
      severity: 'critical',
      variable: 'REQUEST_METHOD',
      message: 'GET or HEAD Request with Body Content',
    });
    expect(rows[0].message).not.toBe(rows[0].severity);
  });

  it('keeps only rules that logged a Coraza warning for the same request', () => {
    const warning = zapEnvelope(
      crsWarning('921230', 'HTTP Range Header detected', 'req-synth-1')
    );
    const block = zapEnvelope(corazaWarning(coreBlock({ matches: MATCHES_NO_MSG })));
    const parsed = parseLogText(`${warning}\n${block}`);
    const rows = logRows(parsed);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      ruleId: '921230',
      variable: 'REQUEST_HEADERS:range',
      message: 'HTTP Range Header detected',
    });
  });

  it('does not use a Coraza warning from a different request id', () => {
    const warning = zapEnvelope(
      crsWarning('921230', 'HTTP Range Header detected', 'req-other')
    );
    const block = `${TIMESTAMP} ${JSON.stringify(coreBlock({ matches: MATCHES_NO_MSG }))}`;
    const rows = logRows(parseLogText(`${warning}\n${block}`));
    expect(rows.map(row => row.ruleId)).toEqual(['921230', '920170']);
    expect(rows[0].message).toBe('HTTP Range Header detected');
  });

  it('adds a fired Coraza rule that is missing from the matches list', () => {
    const warning = zapEnvelope(
      crsWarning('942120', 'SQL Injection Attack: SQL Operator Detected', 'req-synth-1')
    );
    const block = `${TIMESTAMP} ${JSON.stringify(coreBlock({ matches: MATCHES_NO_MSG }))}`;
    const rows = logRows(parseLogText(`${warning}\n${block}`));
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      ruleId: '942120',
      message: 'SQL Injection Attack: SQL Operator Detected',
      severity: 'warning',
    });
  });

  it('keeps a v1 rules array message and ignores kubeWAF diagnostic [msg] JSON', () => {
    const v1 = JSON.stringify({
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
    expect(logRows(parseLogText(`${TIMESTAMP} ${v1}`))[0].message).toBe('URI matched');

    const diagnostic = zapEnvelope(corazaWarning(coreBlock()));
    const messages = parseCorazaRuleMessages(diagnostic);
    expect(messages.get('req-synth-1')?.get('980100')).toBeUndefined();
    expect(messages.get('req-synth-1')?.get('921230')).toBeUndefined();
  });
});
