/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { API_VERSION, KINDS, SECLANG_GROUP, WAF_GROUP } from '../kinds';

export interface CrdState {
  loading: boolean;
  /** Undefined when CRD installation could not be determined. */
  names?: Set<string>;
  /** CRD names whose group discovery failed with a non-404 error. */
  unknown?: Set<string>;
}

export type DiscoveryRequest = (path: string) => Promise<unknown>;

/** API groups whose kubeWAF CRDs are detected through discovery. */
export const CRD_DISCOVERY_GROUPS = [WAF_GROUP, SECLANG_GROUP] as const;

export function discoveryPath(group: string, version: string = API_VERSION): string {
  return `/apis/${group}/${version}`;
}

export function httpStatus(error: unknown): number | undefined {
  if (!error || typeof error !== 'object' || !('status' in error)) {
    return undefined;
  }
  const status = Number((error as { status?: unknown }).status);
  return Number.isFinite(status) ? status : undefined;
}

/**
 * Resource plurals from a discovery APIResourceList. Subresources such as
 * `wafpolicies/status` are ignored. Undefined means the body was not a list.
 */
export function resourceNamesFromDiscovery(body: unknown): string[] | undefined {
  if (!body || typeof body !== 'object') {
    return undefined;
  }
  const resources = (body as { resources?: unknown }).resources;
  if (!Array.isArray(resources)) {
    return undefined;
  }
  const names: string[] = [];
  for (const resource of resources) {
    if (!resource || typeof resource !== 'object') {
      continue;
    }
    const name = (resource as { name?: unknown }).name;
    if (typeof name === 'string' && name !== '' && !name.includes('/')) {
      names.push(name);
    }
  }
  return names;
}

export function crdInstalled(state: CrdState, crdName: string): boolean | undefined {
  if (state.loading || state.unknown?.has(crdName) || !state.names) {
    return undefined;
  }
  return state.names.has(crdName);
}

interface GroupDiscovery {
  group: string;
  /** Installed CRD names for this group. Undefined when the group is unknown. */
  names?: Set<string>;
}

function kindsInGroup(group: string) {
  return KINDS.filter(kind => kind.group === group);
}

function unknownGroup(group: string): GroupDiscovery {
  return { group };
}

function missingGroup(group: string): GroupDiscovery {
  return { group, names: new Set() };
}

async function discoverGroup(group: string, request: DiscoveryRequest): Promise<GroupDiscovery> {
  try {
    const body = await request(discoveryPath(group));
    const resources = resourceNamesFromDiscovery(body);
    if (!resources) {
      return unknownGroup(group);
    }
    const present = new Set(resources);
    const names = new Set<string>();
    for (const kind of kindsInGroup(group)) {
      if (present.has(kind.plural)) {
        names.add(kind.crdName);
      }
    }
    return { group, names };
  } catch (error) {
    if (httpStatus(error) === 404) {
      return missingGroup(group);
    }
    return unknownGroup(group);
  }
}

function crdStateFromGroups(groups: GroupDiscovery[]): CrdState {
  const names = new Set<string>();
  const unknown = new Set<string>();
  for (const group of groups) {
    if (!group.names) {
      for (const kind of kindsInGroup(group.group)) {
        unknown.add(kind.crdName);
      }
      continue;
    }
    for (const name of group.names) {
      names.add(name);
    }
  }
  if (unknown.size === KINDS.length) {
    return { loading: false };
  }
  if (unknown.size === 0) {
    return { loading: false, names };
  }
  return { loading: false, names, unknown };
}

/** Discovers kubeWAF CRDs from API group endpoints. */
export async function loadCrdState(request: DiscoveryRequest): Promise<CrdState> {
  const groups = await Promise.all(
    CRD_DISCOVERY_GROUPS.map(group => discoverGroup(group, request))
  );
  return crdStateFromGroups(groups);
}
