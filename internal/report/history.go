// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

package report

import (
	"sort"
	"time"
)

// RunHistory remembers, for each finding, the runs that raised it and, for each
// check-and-target, every run that exercised it. Together they show a fix that
// did not hold: a finding a run no longer raised (fixed) that a later run
// raised again (came back). The findings API and the report share it so both
// tell the same story.
type RunHistory struct {
	runs map[string][]time.Time // "module\x00target" -> run starts
	seen map[string][]time.Time // finding id -> run starts that raised it
}

// NewRunHistory returns an empty history.
func NewRunHistory() *RunHistory {
	return &RunHistory{runs: map[string][]time.Time{}, seen: map[string][]time.Time{}}
}

// Ran records that a run starting at at exercised the check and target mt.
func (h *RunHistory) Ran(mt string, at time.Time) { h.runs[mt] = append(h.runs[mt], at) }

// Saw records that the run starting at at raised finding id.
func (h *RunHistory) Saw(id string, at time.Time) { h.seen[id] = append(h.seen[id], at) }

// CameBack reports how many times finding id was gone from a run of its check
// and target and then raised again by a later run, and when it last came back.
// A run that did not raise it counts as "gone" only after it was first seen.
func (h *RunHistory) CameBack(id, mt string) (times int, last time.Time) {
	seen := map[int64]bool{}
	var first time.Time
	for _, t := range h.seen[id] {
		seen[t.UnixNano()] = true
		if first.IsZero() || t.Before(first) {
			first = t
		}
	}
	if len(seen) == 0 {
		return 0, time.Time{}
	}
	runs := append([]time.Time(nil), h.runs[mt]...)
	for _, t := range h.seen[id] { // a run that raised it exercised it, whatever its plan said
		runs = append(runs, t)
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].Before(runs[j]) })
	gone := false
	var prev int64
	for i, t := range runs {
		n := t.UnixNano()
		if i > 0 && n == prev {
			continue
		}
		prev = n
		if t.Before(first) {
			continue
		}
		if seen[n] {
			if gone {
				times++
				last = t
				gone = false
			}
			continue
		}
		gone = true
	}
	return times, last
}
