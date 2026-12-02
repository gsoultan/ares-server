// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package connectapi

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	aresv1 "github.com/gsoultan/ares-server/internal/gen/ares/v1"
	"github.com/gsoultan/ares-server/internal/worker"
	"github.com/gsoultan/ares/module"
)

func TestListFindingsFlagsAFixThatDidNotHold(t *testing.T) {
	h := newTestHandler(t)
	ctx := context.Background()
	created, err := h.CreateEngagement(ctx, connect.NewRequest(&aresv1.CreateEngagementRequest{Name: "Regress"}))
	if err != nil {
		t.Fatalf("CreateEngagement: %v", err)
	}
	id := created.Msg.GetId()

	tgt := module.Target{Host: "db.example"}
	res := module.Result{Capability: "datastoreexpose", Kind: "finding", Target: tgt,
		Data: map[string]any{"title": "Redis answers without a password"}}
	t0 := time.Now().Add(-3 * time.Hour)
	t1 := time.Now().Add(-2 * time.Hour)
	t2 := time.Now().Add(-1 * time.Hour)
	// Found, then a run of the same check and target no longer finds it, then it is back.
	h.outcomes.Save(worker.Outcome{JobID: "j0", Engagement: id, Module: "datastoreexpose", Allowed: []module.Target{tgt},
		StartedAt: t0, FinishedAt: t0.Add(time.Minute), Results: []module.Result{res}})
	h.outcomes.Save(worker.Outcome{JobID: "j1", Engagement: id, Module: "datastoreexpose", Allowed: []module.Target{tgt},
		StartedAt: t1, FinishedAt: t1.Add(time.Minute)})

	list := func() *aresv1.Finding {
		resp, err := h.ListFindings(ctx, connect.NewRequest(&aresv1.ListFindingsRequest{EngagementId: id}))
		if err != nil {
			t.Fatalf("ListFindings: %v", err)
		}
		return findingByTitle(t, resp.Msg.GetFindings(), "Redis answers without a password")
	}
	if f := list(); f.GetStillPresent() || f.GetTimesCameBack() != 0 {
		t.Fatalf("after the clean run: still_present=%v came_back=%d", f.GetStillPresent(), f.GetTimesCameBack())
	}

	h.outcomes.Save(worker.Outcome{JobID: "j2", Engagement: id, Module: "datastoreexpose", Allowed: []module.Target{tgt},
		StartedAt: t2, FinishedAt: t2.Add(time.Minute), Results: []module.Result{res}})
	f := list()
	if !f.GetStillPresent() || f.GetTimesCameBack() != 1 || f.GetCameBackAt() != rfc(t2) {
		t.Fatalf("came back not flagged: still_present=%v times=%d at=%q", f.GetStillPresent(), f.GetTimesCameBack(), f.GetCameBackAt())
	}
}
