// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package report

import (
	"testing"
	"time"
)

func TestRunHistoryCameBack(t *testing.T) {
	base := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return base.Add(time.Duration(h) * time.Hour) }
	const mt = "sqliprobe\x00https://shop.test/"

	cases := []struct {
		name      string
		runs      []int // runs of the check+target that did not raise it
		seen      []int // runs that raised it
		wantTimes int
		wantLast  int
	}{
		{"never fixed", nil, []int{1, 2, 3}, 0, 0},
		{"fixed and held", []int{3, 4}, []int{1, 2}, 0, 0},
		{"runs before first sighting do not count", []int{0}, []int{1, 2}, 0, 0},
		{"came back once", []int{2}, []int{1, 3}, 1, 3},
		{"came back twice", []int{2, 4, 5}, []int{1, 3, 6, 7}, 2, 6},
		{"came back then fixed again", []int{2, 4}, []int{1, 3}, 1, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := NewRunHistory()
			for _, r := range c.runs {
				h.Ran(mt, at(r))
			}
			for _, s := range c.seen {
				h.Ran(mt, at(s)) // a run that raised it also exercised it
				h.Saw("f1", at(s))
			}
			n, last := h.CameBack("f1", mt)
			if n != c.wantTimes {
				t.Fatalf("times = %d, want %d", n, c.wantTimes)
			}
			if c.wantTimes > 0 && !last.Equal(at(c.wantLast)) {
				t.Fatalf("last = %v, want %v", last, at(c.wantLast))
			}
		})
	}
}

func TestStateCameBack(t *testing.T) {
	f := Finding{StillPresent: true, Status: "open", CameBack: 1}
	if f.State() != StateCameBack || f.State().Label() == "" {
		t.Fatalf("state = %q", f.State())
	}
	// Someone picking it up again outranks the history.
	f.Status = "in_progress"
	if f.State() != StateInProgress {
		t.Fatalf("state = %q", f.State())
	}
	// Fixed again and proven: proof wins.
	f.Status, f.StillPresent = "open", false
	if f.State() != StateProvenFixed {
		t.Fatalf("state = %q", f.State())
	}
}
