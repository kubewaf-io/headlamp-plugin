/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { Link, SectionBox, StatusLabel } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Alert, Box } from '@mui/material';
import { ReactNode } from 'react';
import { detailRouteForKind, KindInfo } from '../kinds';
import { Condition, conditionLabel, conditionTone, Tone } from '../logic/conditions';

export function ConditionStatus({
  condition,
  missing = 'Not reported',
}: {
  condition?: Condition;
  missing?: string;
}) {
  return (
    <StatusLabel status={conditionTone(condition)}>
      {conditionLabel(condition, missing)}
    </StatusLabel>
  );
}

export function ToneLabel({ tone, children }: { tone: Tone; children: string }) {
  return <StatusLabel status={tone}>{children}</StatusLabel>;
}

export function ObjectLink({
  kind,
  namespace,
  name,
}: {
  kind: string;
  namespace?: string;
  name: string;
}) {
  const routeName = detailRouteForKind(kind);
  if (!routeName || !namespace || name.startsWith('(')) {
    return (
      <>
        {namespace ? `${namespace}/` : ''}
        {name}
      </>
    );
  }
  return (
    <Link routeName={routeName} params={{ namespace, name }}>
      {namespace}/{name}
    </Link>
  );
}

export function MissingCrd({ kind }: { kind: KindInfo }) {
  return (
    <SectionBox title={kind.title}>
      <Alert severity="info">
        {kind.kind} is not available in this cluster. Install the kubeWAF CRDs and the operator,
        then open this page again. Nothing here is cached from another cluster.
      </Alert>
    </SectionBox>
  );
}

export function PageGrid({ children }: { children: ReactNode }) {
  return <Box sx={{ display: 'grid', gap: 2, px: { xs: 1, md: 2 }, pt: 2, pb: 6 }}>{children}</Box>;
}
