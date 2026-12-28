/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

export interface PodIdentity {
  name: string;
  namespace: string;
  labels: Record<string, string>;
}

export interface DataPlaneHints {
  /** Gateway names from WAFPolicy.spec.targetRefs. */
  gateways: string[];
  gatewayNamespace?: string;
  /** status.envoyProxyNamespace, when the controller has programmed a proxy. */
  proxyNamespace?: string;
  proxyName?: string;
}

export type PodRole = 'primary' | 'dataplane' | 'operator';

const ENVOY_NAME = 'envoy';
const PROXY_COMPONENT = 'proxy';
const OPERATOR_NAME = 'kubewaf';
const OWNING_GATEWAY = 'gateway.envoyproxy.io/owning-gateway-name';
const OWNING_GATEWAY_NAMESPACE = 'gateway.envoyproxy.io/owning-gateway-namespace';
const OWNING_GATEWAY_CLASS = 'gateway.envoyproxy.io/owning-gatewayclass';

export function podRole(pod: PodIdentity, hints: DataPlaneHints): PodRole | undefined {
  const labels = pod.labels;
  if (labels['app.kubernetes.io/name'] === OPERATOR_NAME) {
    return 'operator';
  }
  const envoyLike =
    labels['app.kubernetes.io/name'] === ENVOY_NAME ||
    labels['app.kubernetes.io/component'] === PROXY_COMPONENT ||
    Boolean(labels[OWNING_GATEWAY]);
  if (!envoyLike) {
    return undefined;
  }
  const ownsGateway =
    Boolean(labels[OWNING_GATEWAY]) &&
    hints.gateways.includes(labels[OWNING_GATEWAY]) &&
    (!labels[OWNING_GATEWAY_NAMESPACE] ||
      !hints.gatewayNamespace ||
      labels[OWNING_GATEWAY_NAMESPACE] === hints.gatewayNamespace);
  const inProxyNamespace = Boolean(hints.proxyNamespace) && pod.namespace === hints.proxyNamespace;
  const namedProxy = Boolean(hints.proxyName) && pod.name === hints.proxyName;
  if (ownsGateway || inProxyNamespace || namedProxy) {
    return 'primary';
  }
  return 'dataplane';
}

export function rankPods<T extends PodIdentity>(pods: T[], hints: DataPlaneHints): T[] {
  const order: Record<PodRole, number> = { primary: 0, dataplane: 1, operator: 2 };
  return pods
    .map(pod => ({ pod, role: podRole(pod, hints) }))
    .filter((item): item is { pod: T; role: PodRole } => Boolean(item.role))
    .sort((left, right) => {
      const byRole = order[left.role] - order[right.role];
      if (byRole !== 0) {
        return byRole;
      }
      const byNamespace = left.pod.namespace.localeCompare(right.pod.namespace);
      if (byNamespace !== 0) {
        return byNamespace;
      }
      return left.pod.name.localeCompare(right.pod.name);
    })
    .map(item => item.pod);
}

export interface ObjectNameRef {
  kind?: string;
  name?: string;
  namespace?: string;
}

export interface RouteDoc {
  name: string;
  namespace: string;
  parentRefs: ObjectNameRef[];
}

export interface GatewayDoc {
  name: string;
  namespace: string;
  gatewayClassName?: string;
}

export interface GatewayScope {
  name: string;
  namespace: string;
}

export interface Discovery {
  routes: GatewayScope[];
  gateways: GatewayScope[];
  gatewayClasses: string[];
  notes: string[];
}

/** Gateways reached from WAFPolicy targetRefs, including HTTPRoute parentRefs. */
export function discoverScope(
  policyNamespace: string,
  targetRefs: ObjectNameRef[],
  routes: RouteDoc[],
  gatewayDocs: GatewayDoc[]
): Discovery {
  const notes: string[] = [];
  const routeHits: GatewayScope[] = [];
  const gateways: GatewayScope[] = [];
  const seenRoutes = new Set<string>();
  const seenGateways = new Set<string>();
  const addGateway = (namespace: string, name: string) => {
    if (!name) {
      return;
    }
    const ns = namespace || policyNamespace;
    const key = `${ns}/${name}`;
    if (seenGateways.has(key)) {
      return;
    }
    seenGateways.add(key);
    gateways.push({ namespace: ns, name });
  };

  if (targetRefs.length === 0) {
    notes.push('spec.targetRefs is empty, so no Gateway or HTTPRoute can be followed.');
  }
  for (const ref of targetRefs) {
    const kind = ref.kind || '';
    const name = ref.name || '';
    const namespace = ref.namespace || policyNamespace;
    if (kind === 'Gateway' && name) {
      addGateway(namespace, name);
      continue;
    }
    if (kind !== 'HTTPRoute' || !name) {
      if (kind && kind !== 'Gateway') {
        notes.push(`targetRef ${kind}/${name || '(unnamed)'} is not a Gateway or HTTPRoute.`);
      }
      continue;
    }
    const key = `${namespace}/${name}`;
    if (!seenRoutes.has(key)) {
      seenRoutes.add(key);
      routeHits.push({ namespace, name });
    }
    const route = routes.find(item => item.namespace === namespace && item.name === name);
    if (!route) {
      notes.push(`HTTPRoute ${namespace}/${name} was not found, so its parent Gateway is unknown.`);
      continue;
    }
    const parents = route.parentRefs.filter(parent => !parent.kind || parent.kind === 'Gateway');
    if (parents.length === 0) {
      notes.push(`HTTPRoute ${namespace}/${name} has no Gateway parentRef.`);
      continue;
    }
    for (const parent of parents) {
      addGateway(parent.namespace || namespace, parent.name || '');
    }
  }
  if (targetRefs.length > 0 && gateways.length === 0) {
    notes.push('No Gateway was named by targetRefs or by an HTTPRoute parentRef.');
  }
  const classes = new Set<string>();
  for (const gateway of gateways) {
    const doc = gatewayDocs.find(
      item => item.namespace === gateway.namespace && item.name === gateway.name
    );
    if (!doc) {
      notes.push(`Gateway ${gateway.namespace}/${gateway.name} was not found in the cluster.`);
      continue;
    }
    if (doc.gatewayClassName) {
      classes.add(doc.gatewayClassName);
    }
  }
  return {
    routes: routeHits,
    gateways,
    gatewayClasses: [...classes].sort(),
    notes,
  };
}

export function envoyContainer(names: string[]): string {
  return names.find(name => name === 'envoy' || name === 'envoy-proxy') || names[0] || '';
}

export function selectProxyPods<T extends PodIdentity>(
  pods: T[],
  scope: Discovery,
  proxyNamespace?: string,
  proxyName?: string,
  hints?: { policyNamespace?: string; gatewayName?: string }
): { pods: T[]; notes: string[] } {
  const notes = [...scope.notes];
  const labeled = pods.filter(
    pod => ownsGateway(pod, scope.gateways) || ownsClass(pod, scope.gatewayClasses)
  );
  const named =
    proxyName && proxyNamespace
      ? pods.filter(pod => pod.name === proxyName && pod.namespace === proxyNamespace)
      : [];
  const gatewayNamed =
    labeled.length === 0 && named.length === 0 && hints?.gatewayName
      ? pods.filter(pod => ownsNamedGateway(pod, hints.gatewayName || '', hints.policyNamespace))
      : [];
  const fallback =
    labeled.length === 0 && named.length === 0 && gatewayNamed.length === 0 && proxyNamespace
      ? pods.filter(pod => pod.namespace === proxyNamespace && isEnvoyPod(pod))
      : [];
  const policyNamespaceFallback =
    labeled.length === 0 &&
    named.length === 0 &&
    gatewayNamed.length === 0 &&
    fallback.length === 0 &&
    hints?.policyNamespace
      ? pods.filter(pod => pod.namespace === hints.policyNamespace && isEnvoyPod(pod))
      : [];
  if (
    labeled.length === 0 &&
    named.length === 0 &&
    (gatewayNamed.length > 0 || fallback.length > 0 || policyNamespaceFallback.length > 0)
  ) {
    const where =
      gatewayNamed.length > 0
        ? `Gateway ${hints?.gatewayName}`
        : fallback.length > 0
        ? proxyNamespace
        : hints?.policyNamespace;
    notes.push(`No pod is labeled for the discovered Gateway. Showing envoy pods in ${where}.`);
  }
  if (
    labeled.length === 0 &&
    named.length === 0 &&
    gatewayNamed.length === 0 &&
    fallback.length === 0 &&
    policyNamespaceFallback.length === 0
  ) {
    const looked = [
      ...scope.gateways.map(gateway => `${gateway.namespace}/${gateway.name}`),
      ...scope.gatewayClasses.map(name => `class ${name}`),
    ];
    notes.push(
      looked.length === 0
        ? 'No proxy pod could be selected.'
        : `No proxy pod matched ${looked.join(
            ', '
          )}. Envoy Gateway pods are labeled gateway.envoyproxy.io/owning-gateway-name and owning-gateway-namespace, in envoy-gateway-system or the Gateway namespace. Merged gateways use owning-gatewayclass.`
    );
  }
  const chosen = new Map<string, T>();
  for (const pod of [
    ...labeled,
    ...named,
    ...gatewayNamed,
    ...fallback,
    ...policyNamespaceFallback,
  ]) {
    chosen.set(`${pod.namespace}/${pod.name}`, pod);
  }
  const selected = [...chosen.values()].sort(
    (left, right) =>
      left.namespace.localeCompare(right.namespace) || left.name.localeCompare(right.name)
  );
  return { pods: selected, notes };
}

export function scopeSummary(scope: Discovery, proxyNamespace?: string): string {
  const gates = scope.gateways.map(item => `${item.namespace}/${item.name}`).join(', ');
  const routes = scope.routes.map(item => `${item.namespace}/${item.name}`).join(', ');
  const classes = scope.gatewayClasses.join(', ');
  return [
    gates ? `Gateways ${gates}` : 'No Gateway',
    routes ? `HTTPRoutes ${routes}` : '',
    classes ? `GatewayClass ${classes}` : '',
    proxyNamespace ? `status proxy namespace ${proxyNamespace}` : '',
  ]
    .filter(Boolean)
    .join('. ');
}

function isEnvoyPod(pod: PodIdentity): boolean {
  const labels = pod.labels;
  return (
    labels['app.kubernetes.io/name'] === ENVOY_NAME ||
    labels['app.kubernetes.io/component'] === PROXY_COMPONENT ||
    Boolean(labels[OWNING_GATEWAY]) ||
    Boolean(labels[OWNING_GATEWAY_CLASS])
  );
}

function ownsGateway(pod: PodIdentity, gateways: GatewayScope[]): boolean {
  const name = pod.labels[OWNING_GATEWAY];
  if (!name || !isEnvoyPod(pod)) {
    return false;
  }
  const namespace = pod.labels[OWNING_GATEWAY_NAMESPACE];
  return gateways.some(
    gateway => gateway.name === name && (!namespace || namespace === gateway.namespace)
  );
}

function ownsNamedGateway(
  pod: PodIdentity,
  gatewayName: string,
  gatewayNamespace?: string
): boolean {
  if (!gatewayName || !isEnvoyPod(pod)) {
    return false;
  }
  if (pod.labels[OWNING_GATEWAY] !== gatewayName) {
    return false;
  }
  const namespace = pod.labels[OWNING_GATEWAY_NAMESPACE];
  return !gatewayNamespace || !namespace || namespace === gatewayNamespace;
}

function ownsClass(pod: PodIdentity, classes: string[]): boolean {
  const name = pod.labels[OWNING_GATEWAY_CLASS];
  return Boolean(name) && isEnvoyPod(pod) && classes.includes(name);
}
