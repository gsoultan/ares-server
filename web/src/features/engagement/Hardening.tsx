import { useState } from "react";
import { Box, Button, Card, Code, Group, Stack, Text, Title, Tooltip } from "@mantine/core";
import { IconChevronDown, IconChevronUp, IconShieldCheck } from "@tabler/icons-react";
import { Link } from "@tanstack/react-router";
import type { RemediationStep } from "../../lib/findings.ts";
import { EmptyState, LoadingState, Section, SeverityBadge, StatusBadge, ToneBadge } from "../../ui/index.tsx";
import { findingState, findingStateInfo, useFindings, type FindingRecord } from "../workspace/data.ts";

// A hardening control is a defensive safeguard (an ATT&CK mitigation) that,
// once in place, keeps a whole group of findings from reopening. Grouping the
// findings by the control that prevents them turns a list of one-off fixes into
// a short list of durable changes, ranked by what they would close.
export interface HardeningControl {
  id: string;
  name: string;
  findings: FindingRecord[];
  // The "stop it coming back" steps of every finding in the group, de-duplicated.
  prevent: RemediationStep[];
  open: number;
  cameBack: number;
  provenFixed: number;
}

// The most steps a control lists before it says how many more there are.
const MAX_STEPS = 8;
// The controls shown before "Show all", so the page leads with what matters most.
const TOP = 5;

export function hardeningControls(findings: FindingRecord[]): HardeningControl[] {
  const byId = new Map<string, HardeningControl>();
  for (const f of findings) {
    const r = f.finding.remediationDetail;
    if (!r) continue;
    for (const m of r.mitigations) {
      if (!m.id) continue;
      let c = byId.get(m.id);
      if (!c) {
        c = { id: m.id, name: m.name || m.id, findings: [], prevent: [], open: 0, cameBack: 0, provenFixed: 0 };
        byId.set(m.id, c);
      }
      c.findings.push(f);
      const state = findingState(f);
      if (state === "rechecked") c.provenFixed++;
      else c.open++;
      if (state === "came_back") c.cameBack++;
      for (const s of r.prevent) {
        if (!c.prevent.some((p) => p.text === s.text)) c.prevent.push(s);
      }
    }
  }
  // What would close the most: regressions first, then open findings, then size.
  return [...byId.values()].sort(
    (a, b) => b.cameBack - a.cameBack || b.open - a.open || b.findings.length - a.findings.length || a.id.localeCompare(b.id),
  );
}

// Hardening lists, for one engagement, the safeguards that would keep its
// findings fixed, with how many each would close and how many it already has.
export function Hardening({ id }: { id: string }) {
  const { findings, loading } = useFindings(id);
  const [open, setOpen] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const controls = hardeningControls(findings);
  const shown = all ? controls : controls.slice(0, TOP);

  return (
    <Section
      title="Keep it fixed"
      description="The safeguards that stop these findings coming back, most urgent first. Fixing one finding closes one hole; putting a safeguard in place keeps the whole group closed."
    >
      {loading ? (
        <LoadingState />
      ) : controls.length === 0 ? (
        <EmptyState
          icon={<IconShieldCheck size={22} />}
          title="Nothing to harden yet"
          description="When a test finds a weakness, the safeguard that prevents it appears here."
        />
      ) : (
        <Stack gap="sm">
          {shown.map((c) => {
            const isOpen = open === c.id;
            const total = c.findings.length;
            return (
              <Card key={c.id} padding="md" shadow="none" radius="md">
                <Group justify="space-between" wrap="nowrap" align="flex-start" gap="lg">
                  <Box style={{ flex: 1, minWidth: 0 }}>
                    <Tooltip label={`MITRE ATT&CK mitigation ${c.id}`}>
                      <Title order={3} style={{ display: "inline-block" }}>
                        {c.name}
                      </Title>
                    </Tooltip>
                    <Text size="sm" c="dimmed" mt={2}>
                      Prevents {total} {total === 1 ? "finding" : "findings"} in this engagement.
                    </Text>
                  </Box>
                  <Group gap="xs" wrap="wrap" justify="flex-end">
                    {c.cameBack > 0 && <ToneBadge tone="bad">{c.cameBack} came back</ToneBadge>}
                    {c.open > 0 && <ToneBadge tone="warn">{c.open} open</ToneBadge>}
                    {c.provenFixed > 0 && <ToneBadge tone="good">{c.provenFixed} proven fixed</ToneBadge>}
                  </Group>
                </Group>
                <Group mt="sm">
                  <Button
                    variant="subtle"
                    size="compact-sm"
                    ml={-8}
                    aria-expanded={isOpen}
                    rightSection={isOpen ? <IconChevronUp size={14} /> : <IconChevronDown size={14} />}
                    onClick={() => setOpen(isOpen ? null : c.id)}
                  >
                    {isOpen ? "Hide" : "What to put in place"}
                  </Button>
                </Group>
                {isOpen && <ControlDetail c={c} />}
              </Card>
            );
          })}
          {controls.length > TOP && (
            <Group>
              <Button variant="default" size="compact-sm" onClick={() => setAll(!all)}>
                {all ? "Show the top 5" : `Show all ${controls.length} safeguards`}
              </Button>
            </Group>
          )}
        </Stack>
      )}
    </Section>
  );
}

function ControlDetail({ c }: { c: HardeningControl }) {
  const steps = c.prevent.slice(0, MAX_STEPS);
  const more = c.prevent.length - steps.length;
  return (
    <Stack gap="md" mt="md">
      {steps.length > 0 && (
        <Box pt="md" style={{ borderTop: "1px solid var(--ares-line)" }}>
          <Text size="xs" fw={600} c="dimmed" mb="xs">
            Put in place
          </Text>
          <Stack gap="sm">
            {steps.map((s, i) => (
              <Box key={i}>
                <Text size="sm">{s.text}</Text>
                {s.code && (
                  <Code block mt={4}>
                    {s.code}
                  </Code>
                )}
              </Box>
            ))}
            {more > 0 && (
              <Text size="sm" c="dimmed">
                {more} more on the findings below.
              </Text>
            )}
          </Stack>
        </Box>
      )}
      <Box pt="md" style={{ borderTop: "1px solid var(--ares-line)" }}>
        <Text size="xs" fw={600} c="dimmed" mb="xs">
          Findings it keeps closed
        </Text>
        <Stack gap={6}>
          {c.findings.map((f) => (
            <Group key={f.id} justify="space-between" wrap="nowrap" gap="sm">
              <Group gap="xs" wrap="nowrap" style={{ minWidth: 0 }}>
                <SeverityBadge severity={f.finding.severity} />
                <Link
                  to="/engagements/$id"
                  params={{ id: f.engagementId }}
                  search={{ view: "findings", finding: f.id }}
                  style={{ color: "inherit", fontSize: "var(--mantine-font-size-sm)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                >
                  {f.finding.title}
                </Link>
              </Group>
              <StatusBadge info={findingStateInfo(findingState(f))} size="sm" />
            </Group>
          ))}
        </Stack>
      </Box>
    </Stack>
  );
}
