/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { Loader, ResourceListView } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Alert } from '@mui/material';
import { ConditionStatus, MissingCrd, NamespaceLink, RouteLink } from '../components/common';
import { ScoreMark } from '../components/ScoreMark';
import { crdInstalled, useCrdState } from '../hooks';
import { kindById } from '../kinds';
import { namespaceFrom } from '../logic/access';
import { asConditions, findCondition } from '../logic/conditions';
import { crowdSecRuleCount } from '../logic/crowdsec';
import { allowedNamespacesOf, asString, asStringArray, specOf } from '../logic/objects';
import { parsePosture } from '../logic/posture';
import { resourceClassFor } from '../resources';

export function KindList({ kindId }: { kindId: string }) {
  const info = kindById(kindId);
  const resourceClass = resourceClassFor(info);
  const [items, error] = resourceClass.useList();
  const crds = useCrdState();
  const installed = crdInstalled(crds, info.crdName);

  if (crds.loading || (!items && !error)) {
    return <Loader title={`Loading ${info.title}`} />;
  }
  if (installed === false || error?.status === 404) {
    return <MissingCrd kind={info} />;
  }
  return (
    <>
      {error && <Alert severity="error">{error.message}</Alert>}
      <ResourceListView
        title={info.title}
        data={items}
        id={`kubewaf-${info.id}`}
        enableRowActions={false}
        enableRowSelection={false}
        columns={[nameColumn(info.detailRoute), namespaceColumn(), ...extraColumns(info.id), 'age']}
      />
    </>
  );
}

function nameColumn(routeName: string) {
  return {
    id: 'name',
    label: 'Name',
    getValue: (item: ListItem) => item.metadata?.name ?? '',
    render: (item: ListItem) => {
      const namespace = item.metadata?.namespace ?? '';
      const name = item.metadata?.name ?? '';
      if (!namespace || !name) {
        return name;
      }
      return (
        <RouteLink routeName={routeName} params={{ namespace, name }}>
          {name}
        </RouteLink>
      );
    },
  };
}

function namespaceColumn() {
  return {
    id: 'namespace',
    label: 'Namespace',
    getValue: (item: ListItem) => item.metadata?.namespace ?? '',
    render: (item: ListItem) => <NamespaceLink namespace={item.metadata?.namespace ?? ''} />,
  };
}

interface ListItem {
  metadata?: { name?: string; namespace?: string };
  jsonData: {
    spec?: unknown;
    status?: { conditions?: unknown; score?: unknown; findings?: unknown };
  };
}

function extraColumns(id: string) {
  switch (id) {
    case 'wafpolicies':
      return [
        textColumn('Mode', item => asString(specOf(item.jsonData).mode) || 'Blocking'),
        rulesResolvedColumn(),
        scoreColumn(),
      ];
    case 'rulesets':
      return [
        textColumn('From', item => namespaceFrom(allowedNamespacesOf(specOf(item.jsonData)))),
        textColumn('Refs', item => String(refCount(item))),
      ];
    case 'crs':
      return [
        textColumn('Paranoia', item => String(specOf(item.jsonData).paranoia ?? 1)),
        textColumn('From', item => namespaceFrom(allowedNamespacesOf(specOf(item.jsonData)))),
      ];
    case 'includes':
      return [
        textColumn('Placement', item => asString(specOf(item.jsonData).placement) || 'AfterCRS'),
        textColumn(
          'Source',
          item =>
            asString(specOf(item.jsonData).virtualPath) ||
            configMap(specOf(item.jsonData).configMapRef)
        ),
        readyColumn(),
      ];
    case 'exclusions':
      return [textColumn('Rules', item => ruleSummary(specOf(item.jsonData).rules)), readyColumn()];
    case 'crowdseccollections':
      return [
        readyColumn(),
        textColumn('Rules', item => String(crowdSecRuleCount(specOf(item.jsonData)))),
        textColumn('Author', item => asString(specOf(item.jsonData).author)),
        textColumn('Tags', item => asStringArray(specOf(item.jsonData).tags).join(', ')),
      ];
    case 'secrules':
    case 'secactions':
      return [
        textColumn('ID', item => String(metadata(item).id ?? '')),
        textColumn('Phase', item => String(metadata(item).phase ?? '')),
        readyColumn(),
      ];
    default:
      return [];
  }
}

function textColumn(label: string, getValue: (item: ListItem) => string) {
  return { id: label.toLowerCase(), label, getValue };
}

function readyColumn() {
  return {
    id: 'ready',
    label: 'Ready',
    getValue: (item: ListItem) => findCondition(conditions(item), 'Ready')?.status ?? '',
    render: (item: ListItem) => (
      <ConditionStatus condition={findCondition(conditions(item), 'Ready')} />
    ),
  };
}

function scoreColumn() {
  return {
    id: 'score',
    label: 'Score',
    getValue: (item: ListItem) => parsePosture(item.jsonData.status)?.value ?? -1,
    render: (item: ListItem) => {
      const score = parsePosture(item.jsonData.status);
      return <ScoreMark value={score?.value} grade={score?.grade} />;
    },
  };
}

function rulesResolvedColumn() {
  return {
    id: 'rules',
    label: 'RulesResolved',
    getValue: (item: ListItem) => findCondition(conditions(item), 'RulesResolved')?.status ?? '',
    render: (item: ListItem) => (
      <ConditionStatus condition={findCondition(conditions(item), 'RulesResolved')} />
    ),
  };
}

function conditions(item: ListItem) {
  return asConditions(item.jsonData.status?.conditions);
}

function metadata(item: ListItem): Record<string, unknown> {
  const value = specOf(item.jsonData).metadata;
  return value && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

function refCount(item: ListItem): number {
  const refs = specOf(item.jsonData).ruleRefs;
  return Array.isArray(refs) ? refs.length : 0;
}

function configMap(value: unknown): string {
  if (!value || typeof value !== 'object') {
    return '';
  }
  const record = value as Record<string, unknown>;
  return `${String(record.name ?? '')}:${String(record.key ?? '')}`;
}

function ruleSummary(value: unknown): string {
  if (!value || typeof value !== 'object') {
    return '';
  }
  const record = value as Record<string, unknown>;
  if (Array.isArray(record.ids) && record.ids.length > 0) {
    return record.ids.join(', ');
  }
  if (Array.isArray(record.tags)) {
    return record.tags.join(', ');
  }
  return '';
}
