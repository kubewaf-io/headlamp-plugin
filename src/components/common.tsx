/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { Router } from '@kinvolk/headlamp-plugin/lib';
import { SectionBox, StatusLabel } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Alert, Box, Link as MuiLink } from '@mui/material';
import { ReactNode } from 'react';
import { Link as RouterLink } from 'react-router-dom';
import { detailRouteForKind, KindInfo } from '../kinds';
import { Condition, conditionLabel, conditionTone, Tone } from '../logic/conditions';

/** Headlamp pages for kinds this plugin does not own. */
const HEADLAMP_KIND_ROUTES: Record<string, string> = {
  Gateway: 'gateway',
  HTTPRoute: 'httproute',
  GRPCRoute: 'grpcroute',
};

/**
 * Full-page link. Headlamp's Link opens a side drawer for kinds it knows,
 * including Namespace, and that click handler blocks ctrl-click and middle-click.
 * This anchor uses the same route URL and leaves those clicks to the browser.
 */
export function RouteLink({
  routeName,
  params,
  children,
}: {
  routeName: string;
  params?: Record<string, string>;
  children: ReactNode;
}) {
  const to = Router.createRouteURL(routeName, params);
  if (!to) {
    return <>{children}</>;
  }
  return (
    <MuiLink component={RouterLink} to={to}>
      {children}
    </MuiLink>
  );
}

export function NamespaceLink({ namespace }: { namespace: string }) {
  if (!namespace) {
    return null;
  }
  return (
    <RouteLink routeName="namespace" params={{ name: namespace }}>
      {namespace}
    </RouteLink>
  );
}

export function routeForKind(kind: string): string | undefined {
  return detailRouteForKind(kind) ?? HEADLAMP_KIND_ROUTES[kind];
}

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
  const routeName = routeForKind(kind);
  const linkedName =
    routeName && namespace && !name.startsWith('(') ? (
      <RouteLink routeName={routeName} params={{ namespace, name }}>
        {name}
      </RouteLink>
    ) : (
      name
    );
  if (!namespace) {
    return <>{linkedName}</>;
  }
  return (
    <>
      <NamespaceLink namespace={namespace} />/{linkedName}
    </>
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
