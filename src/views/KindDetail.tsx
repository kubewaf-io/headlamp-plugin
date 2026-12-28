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
import {
  ConditionsTable,
  Loader,
  MainInfoSection,
  NameValueTable,
  ObjectEventList,
  SectionBox,
} from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Alert, Table, TableBody, TableCell, TableHead, TableRow } from '@mui/material';
import { useMemo, useState } from 'react';
import { AllowedNamespacesPanel } from '../components/AllowedNamespacesPanel';
import { ConditionStatus, MissingCrd, ObjectLink } from '../components/common';
import {
  CollectionUsers,
  CrowdSecDetail,
  CrowdSecRefSection,
  SecLangBlock,
} from '../components/CrowdSecPanel';
import { ExclusionWizard } from '../components/ExclusionWizard';
import { LogPanel } from '../components/LogPanel';
import { PolicyConfigPanel } from '../components/PolicyConfigPanel';
import { PolicyGraph, targetNodes } from '../components/PolicyGraph';
import { RequestBodyExceptionsPanel } from '../components/RequestBodyExceptionsPanel';
import { ScoreCard } from '../components/ScoreCard';
import { ScoreMark } from '../components/ScoreMark';
import { ScoringRules } from '../components/ScoringRules';
import { crdInstalled, useCatalog, useCrdState } from '../hooks';
import { kindById } from '../kinds';
import { LogRow } from '../logic/blocklog';
import { asConditions, findCondition } from '../logic/conditions';
import {
  crowdSecRuleCount,
  hubListSummary,
  mergeCrowdSecRefs,
  resolveCrowdSecRefs,
  ruleSetsReferencing,
  secLangText,
  statusCrowdSecProblems,
  translatedRuleIds,
} from '../logic/crowdsec';
import { allowedNamespacesOf, asString, objectRefs, specOf, statusOf } from '../logic/objects';
import { auditSummary, metricsSummary, policyConfigDiagramDetail } from '../logic/policyconfig';
import { diagramScores, parsePosture } from '../logic/posture';
import { requestBodyAccessEnabled, requestBodyExceptionSummary } from '../logic/requestbody';
import { resolvePolicy } from '../logic/resolve';
import { resourceClassFor } from '../resources';

export function KindDetail({
  kindId,
  namespace,
  name,
}: {
  kindId: string;
  namespace: string;
  name: string;
}) {
  const info = kindById(kindId);
  const resourceClass = resourceClassFor(info);
  const [item, error] = resourceClass.useGet(name, namespace);
  const crds = useCrdState();
  const catalog = useCatalog();
  const installed = crdInstalled(crds, info.crdName);
  const [logRow, setLogRow] = useState<LogRow | null>(null);

  const spec = specOf(item?.jsonData);
  const status = statusOf(item?.jsonData);
  const conditions = asConditions(status.conditions);
  const resolution = useMemo(() => {
    if (info.kind !== 'WAFPolicy' || !item) {
      return undefined;
    }
    return resolvePolicy(item.jsonData, catalog.index, catalog.namespaces);
  }, [catalog.index, catalog.namespaces, info.kind, item]);
  const crowdRefs = useMemo(() => {
    if (info.kind !== 'RuleSet' || !item) {
      return [];
    }
    return mergeCrowdSecRefs(
      resolveCrowdSecRefs(namespace, spec.ruleRefs, catalog.index, catalog.namespaces),
      statusCrowdSecProblems(status)
    );
  }, [catalog.index, catalog.namespaces, info.kind, item, namespace, spec.ruleRefs, status]);
  const collectionUsers = useMemo(() => {
    if (info.kind !== 'CrowdSecCollection' || !item) {
      return [];
    }
    return ruleSetsReferencing(namespace, name, item.metadata?.labels ?? {}, catalog.index);
  }, [catalog.index, info.kind, item, name, namespace]);

  if (crds.loading || (!item && !error)) {
    return <Loader title={`Loading ${info.kind}`} />;
  }
  if (installed === false) {
    return <MissingCrd kind={info} />;
  }
  if (!item) {
    return (
      <Alert severity="warning">
        {info.kind} {namespace}/{name} was not found.
      </Alert>
    );
  }

  const rulesResolved = findCondition(conditions, 'RulesResolved');
  const ready = findCondition(conditions, 'Ready');
  const access = allowedNamespacesOf(spec);
  const posture = info.kind === 'WAFPolicy' ? parsePosture(status) : undefined;
  const scoreNodes = [...(resolution?.ruleSets ?? []), ...(resolution?.objects ?? [])].map(
    node => ({
      kind: node.kind,
      namespace: node.namespace,
      name: node.name,
      labels: node.object?.labels,
    })
  );
  const points =
    posture && resolution
      ? diagramScores(
          posture.findings,
          scoreNodes,
          { kind: 'WAFPolicy', namespace, name },
          scoreNodes
        )
      : undefined;

  return (
    <>
      <MainInfoSection
        resource={item}
        backLink={Router.createRouteURL(info.listRoute)}
        extraInfo={[
          info.hasStatus
            ? {
                name: info.kind === 'WAFPolicy' ? 'RulesResolved' : 'Ready',
                value: (
                  <ConditionStatus
                    condition={findCondition(
                      conditions,
                      info.kind === 'WAFPolicy' ? 'RulesResolved' : 'Ready'
                    )}
                  />
                ),
              }
            : { name: 'Status', value: 'This kind has no status subresource' },
          ...summaryRows(info.kind, spec, status),
          info.kind === 'WAFPolicy'
            ? { name: 'Score', value: <ScoreMark value={posture?.value} grade={posture?.grade} /> }
            : { name: 'Score', value: '', hide: true },
        ]}
      />
      {info.kind === 'WAFPolicy' && resolution && (
        <PolicyGraph
          policyNamespace={namespace}
          policyName={name}
          mode={asString(spec.mode) || 'Blocking'}
          crsVersion={asString(status.crsVersion)}
          rulesResolved={rulesResolved}
          targets={targetNodes(namespace, spec.targetRefs)}
          resolution={resolution}
          posture={posture}
          points={points}
          bodyAccess={requestBodyAccessEnabled(spec)}
          bodyExceptionSummary={requestBodyExceptionSummary(spec)}
          configSummary={policyConfigDiagramDetail(spec)}
        />
      )}
      {info.kind === 'WAFPolicy' && resolution && <ResolvedTable resolution={resolution} />}
      {info.kind === 'WAFPolicy' && <RequestBodyExceptionsPanel spec={spec} />}
      {info.kind === 'WAFPolicy' && <PolicyConfigPanel spec={spec} />}
      {hasAccess(info.kind) && (
        <AllowedNamespacesPanel
          policy={access}
          ownerNamespace={namespace}
          namespaces={catalog.namespaces}
        />
      )}
      {info.kind === 'RuleSet' && (
        <RefTable title="Rule references" refs={objectRefs(spec.ruleRefs)} />
      )}
      {info.kind === 'RuleSet' && <CrowdSecRefSection rows={crowdRefs} />}
      {info.kind === 'CrowdSecCollection' && <CrowdSecDetail spec={spec} />}
      {info.kind === 'CrowdSecCollection' && <SecLangBlock text={secLangText(status)} />}
      {info.kind === 'CrowdSecCollection' && <CollectionUsers rows={collectionUsers} />}
      {info.kind === 'WAFPolicy' && (
        <RefTable title="Rule set references" refs={objectRefs(spec.ruleSetRefs)} />
      )}
      {info.hasStatus && (
        <SectionBox title="Conditions">
          {rulesResolved && (
            <Alert
              severity={rulesResolved.status === 'True' ? 'success' : 'warning'}
              sx={{ mb: 2 }}
            >
              RulesResolved is {rulesResolved.status}
              {rulesResolved.reason ? ` (${rulesResolved.reason})` : ''}. {rulesResolved.message}
            </Alert>
          )}
          {info.kind === 'CrowdSecCollection' && (
            <Alert severity={ready?.status === 'True' ? 'success' : 'warning'} sx={{ mb: 2 }}>
              {ready
                ? `Ready is ${ready.status}${ready.reason ? ` (${ready.reason})` : ''}. ${
                    ready.message || ''
                  }`
                : 'Ready has not been reported.'}
            </Alert>
          )}
          <ConditionsTable resource={item.jsonData} showLastUpdate />
        </SectionBox>
      )}
      {info.kind === 'WAFPolicy' && <ScoreCard score={posture} />}
      {info.kind === 'WAFPolicy' && (
        <ScoringRules
          score={posture}
          resolved={[...(resolution?.ruleSets ?? []), ...(resolution?.objects ?? [])].map(node => ({
            kind: node.kind,
            namespace: node.namespace,
            name: node.name,
            labels: node.object?.labels,
          }))}
          policy={{ kind: 'WAFPolicy', namespace, name }}
        />
      )}
      {info.kind === 'WAFPolicy' && (
        <LogPanel
          policyNamespace={namespace}
          policyName={name}
          targetRefs={spec.targetRefs}
          proxyNamespace={asString(status.envoyProxyNamespace)}
          proxyName={asString(status.envoyProxyName)}
          gatewayName={asString(status.gatewayName)}
          onCreateExclusion={setLogRow}
        />
      )}
      <ObjectEventList object={item} />
      {info.kind === 'WAFPolicy' && (
        <ExclusionWizard
          row={logRow}
          policyBody={{
            apiVersion: item.jsonData.apiVersion,
            kind: item.jsonData.kind,
            metadata: item.jsonData.metadata,
            spec: spec,
          }}
          onClose={() => setLogRow(null)}
        />
      )}
    </>
  );
}

function hasAccess(kind: string): boolean {
  return (
    kind === 'RuleSet' ||
    kind === 'CRS' ||
    kind === 'Include' ||
    kind === 'Exclusion' ||
    kind === 'CrowdSecCollection'
  );
}

function summaryRows(kind: string, spec: Record<string, unknown>, status: Record<string, unknown>) {
  const rows: { name: string; value: string }[] = [];
  const add = (name: string, value: unknown) => {
    if (value === undefined || value === null || value === '') {
      return;
    }
    rows.push({ name, value: String(value) });
  };
  if (kind === 'WAFPolicy') {
    add('Mode', spec.mode || 'Blocking');
    add('Inspection', spec.inspection || 'RequestOnly');
    add('Request body access', spec.requestBodyAccess === false ? 'Off' : 'On');
    add('Response body access', spec.responseBodyAccess === true ? 'On' : 'Off');
    add('Audit', auditSummary(spec));
    add('Metrics', metricsSummary(spec));
    add('CRS version', status.crsVersion);
    add('Rules loaded', status.rulesLoaded);
    add('Envoy extension policy', status.envoyExtensionPolicyName);
    add('Proxy', joinPair(status.envoyProxyNamespace, status.envoyProxyName));
    add('Gateway', status.gatewayName);
  }
  if (kind === 'CRS') {
    add('Paranoia', spec.paranoia ?? 1);
    add('Detection paranoia', spec.detectionParanoia);
    add('Inbound threshold', spec.inboundAnomalyThreshold);
    add('Outbound threshold', spec.outboundAnomalyThreshold);
    add('Sampling', spec.samplingPercentage);
    add('Allowed methods', arrayText(spec.allowedMethods));
  }
  if (kind === 'Include') {
    add('Placement', spec.placement || 'AfterCRS');
    add('Order', spec.order);
    add('Virtual path', spec.virtualPath);
    add('ConfigMap', configMapText(spec.configMapRef));
  }
  if (kind === 'Exclusion') {
    add('Reason', spec.reason);
    add('Rules', rulesText(spec.rules));
    add('Targets', arrayText(spec.targets));
    add('Rule id', status.ruleID);
    add('Observed generation', status.observedGeneration);
  }
  if (kind === 'CrowdSecCollection') {
    add('Collection', spec.name);
    add('Description', spec.description);
    add('Author', spec.author);
    add('Tags', arrayText(spec.tags));
    add('Rules', crowdSecRuleCount(spec));
    add('Order', spec.order);
    add('Placement', spec.placement || 'AfterCRS');
    add('Hub lists', hubListSummary(spec));
    const ids = translatedRuleIds(status);
    add('Translated ids', ids.length > 0 ? ids.join(', ') : undefined);
  }
  if (kind === 'SecRule' || kind === 'SecAction') {
    const meta = record(spec.metadata);
    add('ID', meta.id);
    add('Phase', meta.phase);
    add('Message', meta.message);
    add('Severity', meta.severity);
    add('Placement', spec.placement);
    add('Order', spec.order);
  }
  if (kind === 'SecRule') {
    add('Chain links', Array.isArray(spec.chain) ? spec.chain.length : undefined);
    add('Operators', chainOperators(spec.chain));
  }
  return rows.map(row => ({ name: row.name, value: row.value }));
}

function ResolvedTable({ resolution }: { resolution: ReturnType<typeof resolvePolicy> }) {
  const rows = [...resolution.ruleSets, ...resolution.objects];
  return (
    <SectionBox title="Resolved objects">
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>Kind</TableCell>
            <TableCell>Object</TableCell>
            <TableCell>Status</TableCell>
            <TableCell>Detail</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {rows.map(row => (
            <TableRow key={`${row.kind}/${row.namespace}/${row.name}/${row.via}`}>
              <TableCell>{row.kind}</TableCell>
              <TableCell>
                <ObjectLink kind={row.kind} namespace={row.namespace} name={row.name} />
              </TableCell>
              <TableCell>{row.statusText}</TableCell>
              <TableCell>{row.detail}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </SectionBox>
  );
}

function RefTable({
  title,
  refs,
}: {
  title: string;
  refs: { group?: string; kind?: string; name?: string; namespace?: string }[];
}) {
  return (
    <SectionBox title={title}>
      <NameValueTable
        rows={refs.map(ref => ({
          name: ref.kind || 'Ref',
          value: (
            <ObjectLink
              kind={ref.kind || ''}
              namespace={ref.namespace}
              name={ref.name || '(selector)'}
            />
          ),
        }))}
      />
    </SectionBox>
  );
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

function arrayText(value: unknown): string {
  return Array.isArray(value) ? value.map(item => String(item)).join(', ') : '';
}

function rulesText(value: unknown): string {
  const rules = record(value);
  return arrayText(rules.ids) || arrayText(rules.tags);
}

function configMapText(value: unknown): string {
  const ref = record(value);
  if (!ref.name) {
    return '';
  }
  return `${String(ref.name)}/${String(ref.key ?? '')}`;
}

function joinPair(left: unknown, right: unknown): string {
  if (!left && !right) {
    return '';
  }
  return [left, right].filter(Boolean).join('/');
}

function chainOperators(chain: unknown): string {
  if (!Array.isArray(chain)) {
    return '';
  }
  return chain
    .map(link => {
      const operator = record(record(link).operator);
      return asString(operator.name);
    })
    .filter(Boolean)
    .join(', ');
}
