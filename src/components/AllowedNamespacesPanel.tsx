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
import { Box, Table, TableBody, TableCell, TableHead, TableRow, Typography } from '@mui/material';
import {
  AllowedNamespaces,
  allowedNamespacesSummary,
  namespaceFrom,
  NamespaceInfo,
  namespaceMayUse,
} from '../logic/access';
import { formatSelector } from '../logic/selector';
import { NamespaceLink } from './common';

export function AllowedNamespacesPanel({
  policy,
  ownerNamespace,
  namespaces,
}: {
  policy: AllowedNamespaces;
  ownerNamespace: string;
  namespaces: NamespaceInfo[];
}) {
  const from = namespaceFrom(policy);
  const selector = formatSelector(policy.selector);
  const sorted = [...namespaces].sort((left, right) => left.name.localeCompare(right.name));
  return (
    <SectionBox title="Who may use this object">
      <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap', mb: 1 }}>
        <Typography variant="body2">allowedNamespaces.from</Typography>
        <StatusLabel status={from === 'All' ? 'warning' : 'success'}>{from}</StatusLabel>
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        {allowedNamespacesSummary(policy, ownerNamespace, namespaces)}
        {from === 'Selector' ? ` Selector: ${selector || '(empty)'}.` : ''} The object's own
        namespace is always allowed. Same is the default when from is empty.
      </Typography>
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>Namespace</TableCell>
            <TableCell>May reference</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {sorted.map(namespace => {
            const allowed = namespaceMayUse(policy, ownerNamespace, namespace);
            return (
              <TableRow key={namespace.name}>
                <TableCell>
                  <NamespaceLink namespace={namespace.name} />
                </TableCell>
                <TableCell>
                  <StatusLabel status={allowed ? 'success' : ''}>
                    {allowed ? 'Yes' : 'No'}
                  </StatusLabel>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </SectionBox>
  );
}
