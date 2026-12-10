/*
 * Copyright 2026 The kubeWAF Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 */

import { SectionBox } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Box, Typography } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer } from 'recharts';
import { PostureScore } from '../logic/posture';
import { gradeColor } from './ScoreMark';

export function ScoreCard({ score }: { score?: PostureScore }) {
  const theme = useTheme();
  if (!score) {
    return (
      <SectionBox title="Posture score">
        <Typography variant="body2" color="text.secondary">
          status.score has not been written yet. The operator fills value, grade, and findings after
          it reconciles the policy.
        </Typography>
      </SectionBox>
    );
  }
  const color = theme.palette[gradeColor(score.grade)].main;
  const earned = score.findings
    .filter(item => item.points > 0)
    .reduce((sum, item) => sum + item.points, 0);
  const lost = score.findings
    .filter(item => item.points < 0)
    .reduce((sum, item) => sum + item.points, 0);
  return (
    <SectionBox title="Posture score">
      <Box sx={{ display: 'flex', gap: 3, alignItems: 'center', flexWrap: 'wrap' }}>
        <Box sx={{ width: 220, height: 220, position: 'relative' }}>
          <ResponsiveContainer width="100%" height="100%">
            <RadialBarChart
              cx="50%"
              cy="50%"
              innerRadius="72%"
              outerRadius="100%"
              data={[{ name: 'score', value: score.value, fill: color }]}
              startAngle={90}
              endAngle={-270}
            >
              <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
              <RadialBar
                dataKey="value"
                fill={color}
                cornerRadius={8}
                background={{ fill: theme.palette.action.hover }}
              />
            </RadialBarChart>
          </ResponsiveContainer>
          <Box
            sx={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <Typography variant="h3" component="p">
              {score.grade}
            </Typography>
            <Typography variant="body2" color="text.secondary">
              {score.value} / 100
            </Typography>
          </Box>
        </Box>
        <Box>
          <Typography variant="body2">
            Findings that add points: {earned}. Findings that subtract points: {lost}.
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            A is 90–100, B is 75–89, C is 60–74, D is 40–59, and F is below 40. The value is clamped
            to 0–100. The six posture rules that can reach 100 are paranoia, engine mode,
            inspection, request body access, response body access, and a baseline RuleSet.
          </Typography>
        </Box>
      </Box>
    </SectionBox>
  );
}
