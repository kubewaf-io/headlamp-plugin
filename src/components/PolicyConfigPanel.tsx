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
import { Alert, Box, Typography } from '@mui/material';
import {
  auditView,
  COMPOSER_AUDIT_METRICS_MIN,
  metricsView,
  needsComposer018,
} from '../logic/policyconfig';

export function PolicyConfigPanel({ spec }: { spec: Record<string, unknown> }) {
  const audit = auditView(spec);
  const metrics = metricsView(spec);
  const composerNote = needsComposer018(spec);

  return (
    <SectionBox title="Logging and metrics">
      <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap', mb: 1 }}>
        <Typography variant="body2">Audit</Typography>
        <StatusLabel status={audit.enabled ? 'success' : ''}>{audit.engine}</StatusLabel>
        {audit.parts ? (
          <Typography variant="caption" color="text.secondary">
            parts {audit.parts}
          </Typography>
        ) : (
          audit.enabled && (
            <Typography variant="caption" color="text.secondary">
              parts from @coraza.conf
            </Typography>
          )
        )}
      </Box>
      <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap', mb: 1 }}>
        <Typography variant="body2">Metrics</Typography>
        <StatusLabel status={metrics.ruleMatches ? 'success' : ''}>
          {metrics.ruleMatches ? 'rule matches' : 'rule matches off'}
        </StatusLabel>
        <StatusLabel status={metrics.matchedRulesMetadata ? 'success' : ''}>
          {metrics.matchedRulesMetadata ? 'matched rules metadata' : 'matched rules metadata off'}
        </StatusLabel>
      </Box>
      {!audit.partsValid && (
        <Alert severity="warning" sx={{ mb: 1 }}>
          logging.audit.parts allows only A, H, K, and Z.
        </Alert>
      )}
      {composerNote && (
        <Typography variant="caption" color="text.secondary">
          Audit RelevantOnly or On, and either metrics field, need composer{' '}
          {COMPOSER_AUDIT_METRICS_MIN} or newer. Unset audit and metrics keep the previous filter
          config.
        </Typography>
      )}
      {!composerNote && (
        <Typography variant="caption" color="text.secondary">
          Audit is off and both metrics flags are false, so the operator emits no SecAudit*
          directives and omits the composer 0.18 metrics keys.
        </Typography>
      )}
    </SectionBox>
  );
}
