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
import { SectionBox, StatusLabel } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Box,
  Button,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { useState } from 'react';
import { Tone } from '../logic/conditions';
import {
  AppSecRuleView,
  appSecRuleViews,
  collectionData,
  collectionLabels,
  collectionSecLang,
  CollectionUse,
  ResolvedCrowdSecRef,
} from '../logic/crowdsec';
import { ObjectLink } from './common';

export function CrowdSecDetail({ spec }: { spec: Record<string, unknown> }) {
  const rules = appSecRuleViews(spec);
  const secLang = collectionSecLang(spec);
  const labels = collectionLabels(spec);
  const data = collectionData(spec);
  const nestedLabels = rules.flatMap(rule =>
    rule.labels.map(([key, value]) => [`${rule.name} ${key}`, value] as [string, string])
  );
  const nestedData = rules.flatMap(rule => rule.data);
  return (
    <>
      <SectionBox title="AppSec rules">
        {rules.length === 0 ? (
          <Typography variant="body2" color="text.secondary">
            spec.appsec-rules is empty.
          </Typography>
        ) : (
          rules.map(rule => <AppSecRuleBlock key={rule.name || rule.description} rule={rule} />)
        )}
      </SectionBox>
      <SectionBox title="SecLang rules">
        {secLang.length === 0 && rules.every(rule => rule.secLang.length === 0) ? (
          <Typography variant="body2" color="text.secondary">
            No seclang_rules on this collection.
          </Typography>
        ) : (
          <Box
            component="pre"
            sx={{ m: 0, fontFamily: 'monospace', fontSize: '0.8rem', whiteSpace: 'pre-wrap' }}
          >
            {[...secLang, ...rules.flatMap(rule => rule.secLang)].join('\n')}
          </Box>
        )}
      </SectionBox>
      <SectionBox title="Labels and data">
        {labels.length === 0 &&
        nestedLabels.length === 0 &&
        data.length === 0 &&
        nestedData.length === 0 ? (
          <Typography variant="body2" color="text.secondary">
            No labels or data.
          </Typography>
        ) : (
          <>
            <PairTable title="Labels" rows={[...labels, ...nestedLabels]} />
            <DataTable rows={[...data, ...nestedData]} />
          </>
        )}
      </SectionBox>
    </>
  );
}

export function SecLangBlock({ text }: { text: string }) {
  const theme = useTheme();
  const [copied, setCopied] = useState(false);
  return (
    <SectionBox title="Translated SecLang">
      <Box
        sx={{
          display: 'flex',
          justifyContent: 'space-between',
          gap: 2,
          alignItems: 'center',
          mb: 1,
        }}
      >
        <Typography variant="body2" color="text.secondary">
          status.secLang is the operator translation. This page does not compile it.
        </Typography>
        <Button
          size="small"
          variant="outlined"
          disabled={!text}
          onClick={() => copyText(text, setCopied)}
        >
          {copied ? 'Copied' : 'Copy'}
        </Button>
      </Box>
      {text ? (
        <Box
          component="pre"
          sx={{
            m: 0,
            p: 2,
            overflow: 'auto',
            maxHeight: 360,
            fontFamily: 'monospace',
            fontSize: '0.8rem',
            lineHeight: 1.5,
            color: theme.palette.text.primary,
            bgcolor: theme.palette.action.hover,
            border: `1px solid ${theme.palette.divider}`,
            borderRadius: 1,
            whiteSpace: 'pre',
          }}
        >
          {text}
        </Box>
      ) : (
        <Typography variant="body2">status.secLang is empty.</Typography>
      )}
    </SectionBox>
  );
}

export function CrowdSecRefSection({ rows }: { rows: ResolvedCrowdSecRef[] }) {
  return (
    <SectionBox title="CrowdSec collections">
      {rows.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          This RuleSet does not reference a CrowdSecCollection.
        </Typography>
      ) : (
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Collection</TableCell>
              <TableCell>Via</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Detail</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {rows.map(row => (
              <TableRow key={`${row.namespace}/${row.name}/${row.via}/${row.statusText}`}>
                <TableCell>
                  <ObjectLink kind="CrowdSecCollection" namespace={row.namespace} name={row.name} />
                </TableCell>
                <TableCell>{row.via}</TableCell>
                <TableCell>
                  <StatusLabel status={refTone(row.statusText)}>{row.statusText}</StatusLabel>
                </TableCell>
                <TableCell>{row.detail}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </SectionBox>
  );
}

export function CollectionUsers({ rows }: { rows: CollectionUse[] }) {
  return (
    <SectionBox title="RuleSets using this collection">
      {rows.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          No RuleSet references this collection.
        </Typography>
      ) : (
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>RuleSet</TableCell>
              <TableCell>Via</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {rows.map(row => (
              <TableRow key={`${row.namespace}/${row.name}`}>
                <TableCell>
                  <ObjectLink kind="RuleSet" namespace={row.namespace} name={row.name} />
                </TableCell>
                <TableCell>{row.via}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </SectionBox>
  );
}

function AppSecRuleBlock({ rule }: { rule: AppSecRuleView }) {
  return (
    <Accordion disableGutters>
      <AccordionSummary expandIcon={<Icon icon="mdi:chevron-down" />}>
        <Typography variant="subtitle2">
          {rule.name || '(unnamed)'}
          {rule.severity ? ` · ${rule.severity}` : ''}
          {` · ${rule.rules.length} rules`}
        </Typography>
      </AccordionSummary>
      <AccordionDetails>
        {rule.description && (
          <Typography variant="body2" sx={{ mb: 1 }}>
            {rule.description}
          </Typography>
        )}
        {rule.rules.length === 0 ? (
          <Typography variant="body2" color="text.secondary">
            No inlined rules.
          </Typography>
        ) : (
          rule.rules.map(line => (
            <Typography key={line} variant="body2" sx={{ fontFamily: 'monospace' }}>
              {line}
            </Typography>
          ))
        )}
        {rule.secLang.length > 0 && (
          <Box
            component="pre"
            sx={{ fontFamily: 'monospace', fontSize: '0.8rem', whiteSpace: 'pre-wrap' }}
          >
            {rule.secLang.join('\n')}
          </Box>
        )}
        {rule.files.length > 0 && (
          <Typography variant="body2" color="warning.main">
            seclang_files_rules is not loaded by this operator: {rule.files.join(', ')}
          </Typography>
        )}
      </AccordionDetails>
    </Accordion>
  );
}

function PairTable({ title, rows }: { title: string; rows: [string, string][] }) {
  if (rows.length === 0) {
    return null;
  }
  return (
    <>
      <Typography variant="subtitle2" sx={{ mt: 1, mb: 1 }}>
        {title}
      </Typography>
      <Table size="small">
        <TableBody>
          {rows.map(([key, value]) => (
            <TableRow key={`${key}/${value}`}>
              <TableCell>{key}</TableCell>
              <TableCell>{value}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </>
  );
}

function DataTable({
  rows,
}: {
  rows: { destFile: string; type: string; sourceURL: string; ttl: string }[];
}) {
  if (rows.length === 0) {
    return null;
  }
  return (
    <>
      <Typography variant="subtitle2" sx={{ mt: 2, mb: 1 }}>
        Data
      </Typography>
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>dest_file</TableCell>
            <TableCell>type</TableCell>
            <TableCell>source_url</TableCell>
            <TableCell>ttl</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {rows.map(row => (
            <TableRow key={`${row.destFile}/${row.sourceURL}`}>
              <TableCell>{row.destFile}</TableCell>
              <TableCell>{row.type}</TableCell>
              <TableCell>{row.sourceURL}</TableCell>
              <TableCell>{row.ttl}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </>
  );
}

function refTone(statusText: string): Tone {
  return statusText === 'Ready' ? 'success' : 'error';
}

function copyText(text: string, setCopied: (value: boolean) => void) {
  const write = navigator.clipboard?.writeText(text);
  if (!write) {
    setCopied(false);
    return;
  }
  void write.then(
    () => setCopied(true),
    () => setCopied(false)
  );
}
