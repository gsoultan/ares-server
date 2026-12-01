// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

import type { ReactNode } from "react";
import { Badge, Box, Group, Stack, Text } from "@mantine/core";
import { IconChevronRight } from "@tabler/icons-react";
import { Link, useNavigate } from "@tanstack/react-router";
import { moduleInfo, techniqueLabel, toneColor } from "../../lib/labels.ts";
import { severityColor, severityMeaning } from "../../lib/findings.ts";
import { groupFindings } from "../../lib/findingGroups.ts";
import { SeverityBadge, StatusBadge } from "../../ui/index.tsx";
import { findingState, findingStateInfo, type FindingRecord } from "../workspace/data.ts";

// FindingsGrouped is the owner-facing view of the same findings the table
// shows. It sorts them into a few named, plain-language buckets, leads each
// finding with its plain title and what it means, and keeps the technical
// name and module one line down. The table (FindingsTable) stays available as
// the detailed view; this changes nothing about the findings themselves.
export function FindingsGrouped({
  findings,
  engagementNames,
}: {
  findings: FindingRecord[];
  // When given, each finding shows which engagement it belongs to.
  engagementNames?: Record<string, string>;
}) {
  const groups = groupFindings(findings);
  return (
    <Stack gap="lg" p="lg">
      {groups.map((g) => (
        <Box
          key={g.category.key}
          style={{ border: "1px solid var(--ares-line)", borderRadius: 10, overflow: "hidden" }}
        >
          <Group
            gap="sm"
            wrap="nowrap"
            p="md"
            style={{ background: "var(--ares-subtle)", borderBottom: "1px solid var(--ares-line)" }}
          >
            <Box
              aria-hidden
              style={{
                width: 36,
                height: 36,
                borderRadius: 8,
                flexShrink: 0,
                display: "grid",
                placeItems: "center",
                background: `var(--mantine-color-${toneColor(g.category.tone)}-light)`,
                color: `var(--mantine-color-${toneColor(g.category.tone)}-light-color)`,
              }}
            >
              <g.category.icon size={20} />
            </Box>
            <Box style={{ flex: 1, minWidth: 0 }}>
              <Text fw={650} fz={15}>
                {g.category.name}
              </Text>
              <Text size="xs" c="dimmed">
                {g.category.note}
              </Text>
            </Box>
            <Badge color={severityColor(g.findings[0]!.finding.severity)} variant="light" size="lg">
              {g.findings.length}
            </Badge>
          </Group>

          <Stack gap={0}>
            {g.findings.map((f) => (
              <GroupedRow key={f.id} f={f} engagementName={engagementNames?.[f.engagementId]} />
            ))}
          </Stack>
        </Box>
      ))}
    </Stack>
  );
}

function GroupedRow({ f, engagementName }: { f: FindingRecord; engagementName?: string }): ReactNode {
  const navigate = useNavigate();
  const sev = f.finding.severity;
  const open = () =>
    void navigate({
      to: "/engagements/$id",
      params: { id: f.engagementId },
      search: { view: "findings", finding: f.id },
    });

  const info = moduleInfo(f.module);
  const techName = info.label && info.label !== f.module ? info.label : f.module;
  const technique = f.finding.technique ? techniqueLabel(f.finding.technique) : undefined;

  return (
    <Group
      gap="md"
      wrap="nowrap"
      align="flex-start"
      p="md"
      className="ares-clickable"
      onClick={open}
      style={{ borderTop: "1px solid var(--ares-line)" }}
    >
      <Box
        aria-hidden
        style={{
          width: 3,
          alignSelf: "stretch",
          borderRadius: 3,
          flexShrink: 0,
          background: `var(--mantine-color-${severityColor(sev)}-filled)`,
        }}
      />
      <Box style={{ flex: 1, minWidth: 0 }}>
        <Group gap="xs" wrap="wrap" align="center">
          <Link
            to="/engagements/$id"
            params={{ id: f.engagementId }}
            search={{ view: "findings", finding: f.id }}
            onClick={(ev) => ev.stopPropagation()}
            style={{ color: "inherit", textDecoration: "none", fontWeight: 600 }}
          >
            {f.finding.title}
          </Link>
          <SeverityBadge severity={sev} />
          <StatusBadge info={findingStateInfo(findingState(f))} size="sm" />
        </Group>

        <Text size="sm" c="dimmed" mt={3}>
          {f.finding.meaning || severityMeaning(sev)}
        </Text>

        <Text size="xs" c="dimmed" mt={6}>
          {`What this is: ${techName}`}
          {technique ? ` · ${technique}` : ""}
          {engagementName ? ` · ${engagementName}` : ""}
        </Text>

        <Group gap={4} mt={7} wrap="nowrap" c="var(--mantine-color-anchor)">
          <Text size="sm" fw={600}>
            How to fix it
          </Text>
          <IconChevronRight size={15} />
        </Group>
      </Box>
    </Group>
  );
}
