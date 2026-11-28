// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

import type { ReactNode } from "react";
import { useState } from "react";
import { Group, SegmentedControl, Text } from "@mantine/core";
import { FindingsGrouped } from "./FindingsGrouped.tsx";
import { FindingsTable } from "./FindingsTable.tsx";
import type { FoundBy } from "./foundBy.ts";
import type { FindingRecord } from "../workspace/data.ts";

type Layout = "simple" | "detailed";

const STORE_KEY = "ares.findings.layout";

// The owner-first view is the default. The reader can switch to the detailed
// table and the choice is remembered per browser; a blocked or private store
// just falls back to the default, so the view always renders.
function readLayout(): Layout {
  try {
    return localStorage.getItem(STORE_KEY) === "detailed" ? "detailed" : "simple";
  } catch {
    return "simple";
  }
}

function writeLayout(v: Layout) {
  try {
    localStorage.setItem(STORE_KEY, v);
  } catch {
    // Per-viewer convenience only; ignore a blocked store.
  }
}

// FindingsView shows one set of findings either as the grouped, plain-language
// buckets (the default, for an owner) or as the detailed table (for an
// analyst). It is the single place the two layouts and their toggle live, so
// the workspace Findings page and an engagement's Findings tab stay in step.
export function FindingsView({
  findings,
  engagementNames,
  foundBy,
  extra,
}: {
  findings: FindingRecord[];
  engagementNames?: Record<string, string>;
  foundBy?: (f: FindingRecord) => FoundBy;
  // A small tag shown under a finding in the detailed table.
  extra?: (f: FindingRecord) => ReactNode;
}) {
  const [layout, setLayout] = useState<Layout>(readLayout);
  const change = (v: string) => {
    const next: Layout = v === "detailed" ? "detailed" : "simple";
    setLayout(next);
    writeLayout(next);
  };

  return (
    <>
      <Group justify="space-between" align="center" px="lg" pt="md" gap="sm" wrap="nowrap">
        <Text size="xs" c="dimmed">
          {layout === "simple"
            ? "Grouped in plain language. Switch to Detailed for the full table."
            : "The full analyst table. Switch to Simple for a plain-language summary."}
        </Text>
        <SegmentedControl
          size="xs"
          aria-label="Choose how findings are shown"
          value={layout}
          onChange={change}
          data={[
            { value: "simple", label: "Simple" },
            { value: "detailed", label: "Detailed" },
          ]}
        />
      </Group>

      {layout === "simple" ? (
        <FindingsGrouped findings={findings} engagementNames={engagementNames} />
      ) : (
        <FindingsTable
          findings={findings}
          engagementNames={engagementNames}
          foundBy={foundBy}
          extra={extra}
        />
      )}
    </>
  );
}
