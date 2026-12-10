/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { ApiProxy } from '@kinvolk/headlamp-plugin/lib';
import { Link } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  FormControlLabel,
  FormLabel,
  Radio,
  RadioGroup,
  Step,
  StepLabel,
  Stepper,
  TextField,
  Typography,
} from '@mui/material';
import { useEffect, useMemo, useState } from 'react';
import { policyParts } from '../logic/blocklog';
import { LogRow } from '../logic/blocklog';
import {
  buildExclusion,
  draftErrors,
  ExclusionDraft,
  ExclusionScope,
  exclusionYaml,
  scopeExplanation,
  suggestExclusionName,
} from '../logic/exclusion';

const STEPS = ['Review the match', 'Choose a scope', 'Name and reason', 'Preview YAML'];

export function ExclusionWizard({
  row,
  policyBody,
  onClose,
}: {
  row: LogRow | null;
  /** WAFPolicy json, used when the user also wants customRules updated. */
  policyBody?: {
    apiVersion?: string;
    kind?: string;
    metadata?: { name?: string; namespace?: string; resourceVersion?: string };
    spec?: { customRules?: unknown[] } & Record<string, unknown>;
  };
  onClose: () => void;
}) {
  const [step, setStep] = useState(0);
  const [draft, setDraft] = useState<ExclusionDraft | null>(null);
  const [nameTouched, setNameTouched] = useState(false);
  const [attach, setAttach] = useState(true);
  const [error, setError] = useState('');
  const [created, setCreated] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!row) {
      return;
    }
    const policy = policyParts(row.policy);
    const scope: ExclusionScope = row.variable ? 'variable' : 'rule';
    setDraft({
      name: suggestExclusionName(row.ruleId, scope),
      namespace: policy.namespace,
      reason: defaultReason(row),
      ruleId: Number(row.ruleId),
      scope,
      variable: row.variable,
      path: row.uri && row.uri.startsWith('/') ? row.uri : `/${row.uri || ''}`,
      pathType: 'exact',
      method: row.method || '',
      limitMethod: Boolean(row.method),
    });
    setNameTouched(false);
    setStep(0);
    setError('');
    setCreated('');
    setAttach(true);
  }, [row]);

  const yaml = useMemo(() => (draft ? exclusionYaml(buildExclusion(draft)) : ''), [draft]);
  const errors = draft ? draftErrors(draft) : ['Nothing to create'];
  const sameNamespace =
    Boolean(draft) &&
    Boolean(policyBody?.metadata?.namespace) &&
    policyBody?.metadata?.namespace === draft?.namespace;

  function update(patch: Partial<ExclusionDraft>) {
    setDraft(current => (current ? { ...current, ...patch } : current));
  }

  function chooseScope(scope: ExclusionScope) {
    if (!draft) {
      return;
    }
    update({
      scope,
      name: nameTouched ? draft.name : suggestExclusionName(String(draft.ruleId), scope),
    });
  }

  async function create() {
    if (!draft || errors.length > 0) {
      setError(errors.join(' '));
      return;
    }
    setBusy(true);
    setError('');
    try {
      await ApiProxy.apply(buildExclusion(draft));
      const policyName = policyBody?.metadata?.name;
      const policyNamespace = policyBody?.metadata?.namespace;
      if (attach && policyName && policyNamespace && policyNamespace === draft.namespace) {
        const customRules = Array.isArray(policyBody?.spec?.customRules)
          ? [...policyBody.spec.customRules]
          : [];
        const already = customRules.some(item => {
          const record = item as { kind?: string; name?: string };
          return record.kind === 'Exclusion' && record.name === draft.name;
        });
        if (!already) {
          customRules.push({ kind: 'Exclusion', name: draft.name });
        }
        await ApiProxy.apply({
          apiVersion: policyBody?.apiVersion || 'waf.kubewaf.io/v1alpha1',
          kind: policyBody?.kind || 'WAFPolicy',
          metadata: {
            ...policyBody?.metadata,
            name: policyName,
            namespace: policyNamespace,
          },
          spec: { ...policyBody?.spec, customRules },
        });
      }
      setCreated(draft.name);
    } catch (createError) {
      setError(createError instanceof Error ? createError.message : 'The API request failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={Boolean(row)} onClose={onClose} fullWidth maxWidth="md">
      <DialogTitle>Create an Exclusion</DialogTitle>
      <DialogContent>
        <Stepper activeStep={step} sx={{ mb: 3, mt: 1 }}>
          {STEPS.map(label => (
            <Step key={label}>
              <StepLabel>{label}</StepLabel>
            </Step>
          ))}
        </Stepper>
        {draft && row && step === 0 && <ReviewStep row={row} draft={draft} />}
        {draft && step === 1 && (
          <FormControl>
            <FormLabel id="kubewaf-scope-label">Scope</FormLabel>
            <RadioGroup
              aria-labelledby="kubewaf-scope-label"
              value={draft.scope}
              onChange={event => chooseScope(event.target.value as ExclusionScope)}
            >
              <ScopeChoice value="rule" />
              <ScopeChoice value="variable" disabled={!draft.variable} />
              <ScopeChoice value="path" />
            </RadioGroup>
          </FormControl>
        )}
        {draft && step === 2 && (
          <Box sx={{ display: 'grid', gap: 2 }}>
            <TextField
              label="Name"
              value={draft.name}
              onChange={event => {
                setNameTouched(true);
                update({ name: event.target.value });
              }}
              helperText="DNS label in the policy namespace."
            />
            <TextField
              label="Namespace"
              value={draft.namespace}
              onChange={event => update({ namespace: event.target.value })}
            />
            <TextField
              label="Reason"
              value={draft.reason}
              onChange={event => update({ reason: event.target.value })}
              helperText="Required. Say why this exception exists."
              multiline
              minRows={2}
            />
            {draft.scope === 'variable' && (
              <TextField
                label="Variable"
                value={draft.variable}
                onChange={event => update({ variable: event.target.value })}
                helperText="collection:key, for example REQUEST_HEADERS:range. A bare collection is rejected."
              />
            )}
            {draft.scope === 'path' && (
              <>
                <TextField
                  label="Path"
                  value={draft.path}
                  onChange={event => update({ path: event.target.value })}
                />
                <FormControl>
                  <FormLabel id="kubewaf-path-type">Path match</FormLabel>
                  <RadioGroup
                    aria-labelledby="kubewaf-path-type"
                    value={draft.pathType}
                    onChange={event =>
                      update({ pathType: event.target.value === 'prefix' ? 'prefix' : 'exact' })
                    }
                  >
                    <FormControlLabel value="exact" control={<Radio />} label="Exact path" />
                    <FormControlLabel
                      value="prefix"
                      control={<Radio />}
                      label="Prefix, including children"
                    />
                  </RadioGroup>
                </FormControl>
                <FormControlLabel
                  control={
                    <Checkbox
                      checked={draft.limitMethod}
                      onChange={event => update({ limitMethod: event.target.checked })}
                    />
                  }
                  label={draft.method ? `Only ${draft.method}` : 'Limit to the logged method'}
                />
              </>
            )}
          </Box>
        )}
        {draft && step === 3 && (
          <Box>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
              This is the Exclusion object that will be created with the Kubernetes API. It is not
              applied until you create it. A WAFPolicy uses it only when customRules or a RuleSet
              names it.
            </Typography>
            {sameNamespace && (
              <FormControlLabel
                control={
                  <Checkbox checked={attach} onChange={event => setAttach(event.target.checked)} />
                }
                label={`Also add customRules entry on ${policyBody?.metadata?.namespace}/${policyBody?.metadata?.name}`}
              />
            )}
            <Box
              component="pre"
              sx={{
                p: 1.5,
                mt: 1,
                overflow: 'auto',
                border: 1,
                borderColor: 'divider',
                borderRadius: 1,
                fontFamily: 'inherit',
              }}
            >
              {yaml}
            </Box>
            {errors.length > 0 && <Alert severity="warning">{errors.join(' ')}</Alert>}
          </Box>
        )}
        {error && (
          <Alert severity="error" sx={{ mt: 2 }}>
            {error}
          </Alert>
        )}
        {created && draft && (
          <Alert severity="success" sx={{ mt: 2 }}>
            Created{' '}
            <Link
              routeName="kubewaf-exclusions-detail"
              params={{ namespace: draft.namespace, name: created }}
            >
              {draft.namespace}/{created}
            </Link>
            .
          </Alert>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Close</Button>
        <Button
          onClick={() => setStep(current => Math.max(0, current - 1))}
          disabled={step === 0 || busy}
        >
          Back
        </Button>
        {step < 3 ? (
          <Button variant="contained" onClick={() => setStep(current => current + 1)}>
            Next
          </Button>
        ) : (
          <Button
            variant="contained"
            onClick={create}
            disabled={busy || errors.length > 0 || Boolean(created)}
          >
            {busy ? 'Creating' : 'Create Exclusion'}
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}

function ReviewStep({ row, draft }: { row: LogRow; draft: ExclusionDraft }) {
  const fields: Array<[string, string]> = [
    ['Rule id', row.ruleId],
    ['Message', row.message],
    ['Variable', row.variable || '(the line did not name a variable)'],
    ['Method', row.method],
    ['URI', row.uri],
    ['Policy', row.policy],
    ['Action', row.action],
    ['Time', row.timestamp || ''],
    ['Namespace', draft.namespace],
  ];
  return (
    <Box>
      <Typography variant="body2" sx={{ mb: 2 }}>
        An Exclusion removes a rule or stops it from inspecting one variable. The values below come
        from the log line. The matched bytes are not copied into the Exclusion.
      </Typography>
      {fields.map(([label, value]) => (
        <Typography key={label} variant="body2">
          <strong>{label}.</strong> {value}
        </Typography>
      ))}
    </Box>
  );
}

function ScopeChoice({ value, disabled }: { value: ExclusionScope; disabled?: boolean }) {
  const title =
    value === 'rule' ? 'Whole rule' : value === 'variable' ? 'Specific variable' : 'Specific path';
  return (
    <FormControlLabel
      value={value}
      disabled={disabled}
      control={<Radio />}
      label={
        <Box>
          <Typography variant="body1">{title}</Typography>
          <Typography variant="body2" color="text.secondary">
            {scopeExplanation(value)}
          </Typography>
        </Box>
      }
    />
  );
}

function defaultReason(row: LogRow): string {
  const where = [row.method, row.uri].filter(Boolean).join(' ');
  const variable = row.variable ? ` on ${row.variable}` : '';
  return `Exclude rule ${row.ruleId}${variable}${where ? ` for ${where}` : ''}`.slice(0, 512);
}
