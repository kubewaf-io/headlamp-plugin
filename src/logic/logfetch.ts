/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

/** Pod log lines are fetched with HTTP GET. Follow polls; it does not open a WebSocket. */
export const LOG_POLL_MS = 4000;

export function podLogPath(namespace: string, name: string): string {
  return `/api/v1/namespaces/${encodeURIComponent(namespace)}/pods/${encodeURIComponent(name)}/log`;
}

export function podLogQuery(options: {
  container: string;
  tailLines?: number;
  sinceSeconds?: number;
  sinceTime?: string;
}): Record<string, string> {
  const query: Record<string, string> = {
    container: options.container,
    timestamps: 'true',
  };
  if (options.sinceTime) {
    query.sinceTime = options.sinceTime;
  } else if (options.sinceSeconds) {
    query.sinceSeconds = String(options.sinceSeconds);
  }
  if (!options.sinceTime && options.tailLines) {
    query.tailLines = String(options.tailLines);
  }
  return query;
}

/** Drop lines already seen. Kubernetes sinceTime is inclusive, so the last line repeats. */
export function dedupeLines(
  seen: Set<string>,
  text: string
): { fresh: string[]; seen: Set<string> } {
  const next = new Set(seen);
  const fresh: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line) {
      continue;
    }
    if (next.has(line)) {
      continue;
    }
    next.add(line);
    fresh.push(line);
  }
  return { fresh, seen: next };
}

const LEADING_TIME = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)/;

export function newestLogTime(lines: string[]): string | undefined {
  let newest = '';
  for (const line of lines) {
    const time = line.match(LEADING_TIME)?.[1];
    if (time && time > newest) {
      newest = time;
    }
  }
  return newest || undefined;
}

export function formatLogError(pod: string, error: unknown): string {
  const status =
    error && typeof error === 'object' && 'status' in error
      ? Number((error as { status?: number }).status)
      : undefined;
  const message = error instanceof Error ? error.message : 'Unable to read pod logs';
  if (status === 403) {
    return `${pod}: HTTP 403. This account cannot get pods/log. ${message}`;
  }
  if (status) {
    return `${pod}: HTTP ${status}. ${message}`;
  }
  return `${pod}: ${message}`;
}
