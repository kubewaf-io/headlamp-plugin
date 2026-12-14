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
  Box,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TablePagination,
  TableRow,
  Typography,
} from '@mui/material';
import { useEffect, useState } from 'react';
import {
  AllowedNamespaces,
  allowedNamespacesSummary,
  DEFAULT_NAMESPACE_PAGE_SIZE,
  NAMESPACE_PAGE_SIZES,
  namespaceFrom,
  NamespaceInfo,
  namespacePage,
  referenceableNamespaces,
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
  const allowed = referenceableNamespaces(policy, ownerNamespace, namespaces);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState<number>(DEFAULT_NAMESPACE_PAGE_SIZE);
  const viewKey = `${ownerNamespace}\0${from}\0${selector}`;

  useEffect(() => {
    setPage(0);
  }, [viewKey]);

  const lastPage = Math.max(0, Math.ceil(allowed.length / rowsPerPage) - 1);
  const currentPage = Math.min(page, lastPage);
  const visible = namespacePage(allowed, currentPage, rowsPerPage);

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
          </TableRow>
        </TableHead>
        <TableBody>
          {visible.length === 0 ? (
            <TableRow>
              <TableCell>No namespace may reference this object.</TableCell>
            </TableRow>
          ) : (
            visible.map(namespace => (
              <TableRow key={namespace.name}>
                <TableCell>
                  <NamespaceLink namespace={namespace.name} />
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
      <TablePagination
        component="div"
        count={allowed.length}
        page={currentPage}
        onPageChange={(_event, nextPage) => setPage(nextPage)}
        rowsPerPage={rowsPerPage}
        onRowsPerPageChange={event => {
          setRowsPerPage(Number(event.target.value));
          setPage(0);
        }}
        rowsPerPageOptions={[...NAMESPACE_PAGE_SIZES]}
      />
    </SectionBox>
  );
}
