// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package report

import (
	"strings"
	"testing"

	"github.com/gsoultan/ares/module"
)

// A finding's guidance names exactly what Ares confirmed: the affected line in
// the report, and catalog steps filled with the finding's own facts.
func TestReportGuidanceNamesTheConfirmedComponent(t *testing.T) {
	f := findingFromResult(module.Result{
		Capability: "sqliprobe", Kind: "finding", Technique: "T1190",
		Data: map[string]any{
			"title": "SQL injection confirmed", "severity": "critical", "issueKey": "sql-injection",
			"param": "item_id", "url": "https://shop.example.test/search?item_id=1",
		},
	})
	if !strings.Contains(f.Guidance.Summary, "item_id") {
		t.Fatalf("summary should name the parameter: %q", f.Guidance.Summary)
	}
	var b strings.Builder
	writeGuidanceMarkdown(&b, f.Guidance, f.Remediation)
	if !strings.Contains(b.String(), "**Affected:**") || !strings.Contains(b.String(), "parameter item_id") {
		t.Fatalf("markdown should carry the affected line:\n%s", b.String())
	}
}
