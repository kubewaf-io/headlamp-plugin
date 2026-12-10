/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { Box, Chip, Typography } from '@mui/material';
import { Grade } from '../logic/posture';

export function gradeColor(grade?: Grade): 'success' | 'info' | 'primary' | 'warning' | 'error' {
  switch (grade) {
    case 'A':
      return 'success';
    case 'B':
      return 'info';
    case 'C':
      return 'primary';
    case 'D':
      return 'warning';
    case 'F':
      return 'error';
    default:
      return 'info';
  }
}

export function ScoreMark({ value, grade }: { value?: number; grade?: Grade }) {
  if (value === undefined || !grade) {
    return <Typography variant="body2">Not yet computed</Typography>;
  }
  return (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, minWidth: 120 }}>
      <Chip size="small" label={grade} color={gradeColor(grade)} />
      <Box sx={{ flex: 1 }}>
        <Typography variant="caption">{value}</Typography>
        <Box sx={{ height: 6, bgcolor: 'action.hover', borderRadius: 1 }} aria-hidden>
          <Box
            sx={{
              width: `${Math.max(0, Math.min(100, value))}%`,
              height: '100%',
              bgcolor: `${gradeColor(grade)}.main`,
              borderRadius: 1,
            }}
          />
        </Box>
      </Box>
    </Box>
  );
}
