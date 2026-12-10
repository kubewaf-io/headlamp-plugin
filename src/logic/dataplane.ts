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
