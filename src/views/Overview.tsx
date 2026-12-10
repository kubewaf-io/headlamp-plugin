/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { Link, SectionBox } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Alert, Box, Paper, Table, TableBody, TableCell, TableHead, TableRow, Typography } from '@mui/material';
import { ObjectLink } from '../components/common';
import { countByKind, crdInstalled, ListedObject, useCatalog, useCrdState } from '../hooks';
import { KindInfo,KINDS } from '../kinds';
import { asConditions, Condition, failingConditions } from '../logic/conditions';

export function Overview() {
  const crds = useCrdState();
  const catalog = useCatalog();
  const counts = countByKind(catalog.items);
  const installed = KINDS.filter(kind => crdInstalled(crds, kind.crdName) !== false);
  const missing = KINDS.filter(kind => crdInstalled(crds, kind.crdName) === false);
  const attention = catalog.items.flatMap(item =>
    failingConditions(asConditions(recordStatus(item))).map(condition => ({
      item,
      condition,
      kind: KINDS.find(kind => kind.kind === item.jsonData.kind),
    }))
  );

  return (
    <Box sx={{ display: 'grid', gap: 2, px: { xs: 1, md: 2 }, pt: 2, pb: 6 }}>
      <Typography variant="h4" component="h1">
        kubeWAF
      </Typography>
      <Typography variant="body2" color="text.secondary">
        Policies, rule sets, and the objects they resolve. Counts follow the namespaces selected in
        Headlamp.
      </Typography>
      {missing.length === KINDS.length && !crds.loading && (
        <Alert severity="info">
          The kubeWAF CRDs are not installed in this cluster. Lists stay empty until the operator
          is installed. This page does not invent resources.
        </Alert>
      )}
      {missing.length > 0 && missing.length < KINDS.length && (
        <Alert severity="warning">
          Missing CRDs: {missing.map(kind => kind.crdName).join(', ')}.
        </Alert>
      )}
      <Box
        sx={{
          display: 'grid',
          gap: 2,
          gridTemplateColumns: { xs: '1fr 1fr', md: 'repeat(4, minmax(0, 1fr))' },
        }}
      >
        {installed.map(kind => (
          <CountCard key={kind.id} kind={kind} count={counts[kind.kind] ?? 0} />
        ))}
      </Box>
      <SectionBox title="Needs attention">
        {attention.length === 0 ? (
          <Typography variant="body2" color="text.secondary">
            No resources have a failing condition.
          </Typography>
        ) : (
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Kind</TableCell>
                <TableCell>Object</TableCell>
                <TableCell>Condition</TableCell>
                <TableCell>Reason</TableCell>
                <TableCell>Message</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {attention.map(({ item, condition, kind }) => (
                <TableRow key={`${item.metadata?.uid}-${condition.type}`}>
                  <TableCell>{kind?.kind || item.jsonData.kind}</TableCell>
                  <TableCell>
                    <ObjectLink
                      kind={item.jsonData.kind || ''}
                      namespace={item.metadata?.namespace}
                      name={item.metadata?.name || ''}
                    />
                  </TableCell>
                  <TableCell>{condition.type}</TableCell>
                  <TableCell>{condition.reason}</TableCell>
                  <TableCell>{condition.message}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </SectionBox>
    </Box>
  );
}

function CountCard({ kind, count }: { kind: KindInfo; count: number }) {
  return (
    <Paper variant="outlined" sx={{ p: 2 }}>
      <Link routeName={kind.listRoute}>
        <Typography variant="h4" component="p">
          {count}
        </Typography>
        <Typography variant="body2" color="text.secondary">
          {kind.title}
        </Typography>
      </Link>
    </Paper>
  );
}

function recordStatus(item: ListedObject): unknown {
  const status = item.jsonData.status;
  if (!status || typeof status !== 'object') {
    return undefined;
  }
  return (status as { conditions?: Condition[] }).conditions;
}
