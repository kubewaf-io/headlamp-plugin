/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { Icon } from '@iconify/react';
import {
  registerKindIcon,
  registerRoute,
  registerSidebarEntry,
} from '@kinvolk/headlamp-plugin/lib';
import { useParams } from 'react-router-dom';
import { KINDS } from './kinds';
import { KindDetail } from './views/KindDetail';
import { KindList } from './views/KindList';
import { Overview } from './views/Overview';

const ICONS: Record<string, string> = {
  WAFPolicy: 'mdi:shield-lock-outline',
  RuleSet: 'mdi:format-list-bulleted',
  CRS: 'mdi:shield-search',
  Include: 'mdi:file-document-outline',
  Exclusion: 'mdi:shield-off-outline',
  CrowdSecCollection: 'mdi:shield-bug-outline',
  SecRule: 'mdi:code-braces',
  SecAction: 'mdi:lightning-bolt-outline',
};

registerSidebarEntry({
  parent: null,
  name: 'kubewaf',
  label: 'kubeWAF',
  url: '/kubewaf',
  icon: 'mdi:shield-lock-outline',
});

registerSidebarEntry({
  parent: 'kubewaf',
  name: 'kubewaf-overview',
  label: 'Overview',
  url: '/kubewaf',
});

registerRoute({
  path: '/kubewaf',
  sidebar: 'kubewaf-overview',
  name: 'kubewaf',
  exact: true,
  component: Overview,
});

for (const kind of KINDS) {
  registerKindIcon(
    kind.kind,
    { icon: <Icon icon={ICONS[kind.kind] || 'mdi:shield-outline'} /> },
    kind.group
  );
  registerSidebarEntry({
    parent: 'kubewaf',
    name: kind.listRoute,
    label: kind.title,
    url: `/kubewaf/${kind.id}`,
  });
  registerRoute({
    path: `/kubewaf/${kind.id}`,
    sidebar: kind.listRoute,
    name: kind.listRoute,
    exact: true,
    component: function KindListRoute() {
      return <KindList kindId={kind.id} />;
    },
  });
  registerRoute({
    path: `/kubewaf/${kind.id}/:namespace/:name`,
    sidebar: kind.listRoute,
    name: kind.detailRoute,
    exact: true,
    component: function KindDetailRoute() {
      const params = useParams<{ namespace: string; name: string }>();
      return (
        <KindDetail kindId={kind.id} namespace={params.namespace || ''} name={params.name || ''} />
      );
    },
  });
}
