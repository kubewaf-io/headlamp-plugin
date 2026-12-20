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
  Alert,
  Box,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { requestBodyAccessEnabled, requestBodyExceptionViews } from '../logic/requestbody';

export function RequestBodyExceptionsPanel({ spec }: { spec: Record<string, unknown> }) {
  const enabled = requestBodyAccessEnabled(spec);
  const rows = requestBodyExceptionViews(spec);
  if (rows.length === 0) {
    return null;
  }

  return (
    <SectionBox title="Request body access exceptions">
      <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap', mb: 1 }}>
        <Typography variant="body2">requestBodyAccess</Typography>
        <StatusLabel status={enabled ? 'success' : 'warning'}>{enabled ? 'On' : 'Off'}</StatusLabel>
        <Typography variant="caption" color="text.secondary">
          {rows.length} {rows.length === 1 ? 'exception' : 'exceptions'}
        </Typography>
      </Box>
      {!enabled && (
        <Alert severity="info" sx={{ mb: 2 }}>
          Request body access is off, so these exceptions are a no-op. Body inspection is already
          skipped for every request.
        </Alert>
      )}
      {enabled && (
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Each exception turns request body access off for matching requests. The compiler emits one
          Early phase-1 rule per entry, ids 988000 plus the list index, before the CRS include.
        </Typography>
      )}
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>#</TableCell>
            <TableCell>Paths</TableCell>
            <TableCell>Methods</TableCell>
            <TableCell>Reason</TableCell>
            <TableCell>Rule</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {rows.map(row => (
            <TableRow key={row.index}>
              <TableCell>{row.index}</TableCell>
              <TableCell>{row.paths.length > 0 ? row.paths.join(', ') : '—'}</TableCell>
              <TableCell>{row.methods.length > 0 ? row.methods.join(', ') : '—'}</TableCell>
              <TableCell>{row.reason || '—'}</TableCell>
              <TableCell>{enabled ? row.ruleId : '—'}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </SectionBox>
  );
}
