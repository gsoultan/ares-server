// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of Ares and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Package worker runs jobs. It is the choke point where the permission gate is
// enforced: before any module sees a target, the worker checks it against the
// engagement's scope and records every denial. A module also re-checks the
// gate, so there are two independent barriers between a job and a target.
package worker

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gsoultan/ares-server/internal/engagement"
	"github.com/gsoultan/ares-server/internal/eta"
	"github.com/gsoultan/ares-server/internal/queue"
	"github.com/gsoultan/ares-server/internal/technique"
	"github.com/gsoultan/ares/module"
	"github.com/gsoultan/ares/remediation"
	"github.com/gsoultan/ares/websession"
)

// AuthProvider builds the authenticated session an engagement's probes run
// under, from the workspace's stored, sealed credential. It returns a nil
// session when the engagement has no credential (the probes then run
// anonymously, as before). internal/authprofile.Provider satisfies it.
type AuthProvider interface {
	SessionFor(ctx context.Context, eng *engagement.Engagement) (*websession.Session, error)
}

// Denial records a target that the gate refused.
type Denial struct {
	Target module.Target `json:"target"`
	Reason string        `json:"reason"`
}

// Outcome is the full record of one processed job.
type Outcome struct {
	JobID      string          `json:"jobId"`
	Engagement string          `json:"engagement"`
	Module     string          `json:"module"`
	Allowed    []module.Target `json:"allowed"`
	Denied     []Denial        `json:"denied"`
	Results    []module.Result `json:"results"`
	Error      string          `json:"error,omitempty"`
	StartedAt  time.Time       `json:"startedAt"`
	FinishedAt time.Time       `json:"finishedAt"`
	// CurrentCapability names the capability whose result was most recently
	// emitted while the job is still running; it is cleared when the job finishes.
	// It lets a live view show forward motion ("running headerprobe…").
	CurrentCapability string `json:"currentCapability,omitempty"`
	// Progress is the module's own latest account of how far it has got, for
	// modules that report one (see module.Tracker); nil otherwise. It is kept
	// on the final outcome too, so a finished job shows its last step count.
	Progress *module.Progress `json:"progress,omitempty"`
	// Recheck is the result of a reproduce-on-demand run of a finding's proof:
	// set only when the job was a re-check that actually ran against its
	// target. It lives on the outcome, so it is stored, sealed and scoped to the
	// workspace exactly like the job's results.
	Recheck *RecheckResult `json:"recheck,omitempty"`
}

// RecheckResult records one re-check of a finding: whether the new run emitted
// a proof with the same claim, and that proof's fingerprint.
type RecheckResult struct {
	FindingID   string `json:"findingId"`
	Claim       string `json:"claim"`
	Reproduced  bool   `json:"reproduced"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Running reports whether this outcome is an in-flight snapshot (the job has not
// finished yet). A live view uses it to distinguish partial from final results.
func (o Outcome) Running() bool { return o.FinishedAt.IsZero() }

// OutcomeStore keeps job outcomes for the API to read back.
type OutcomeStore interface {
	Save(Outcome)
	Get(jobID string) (Outcome, bool)
	// ByEngagement returns every recorded outcome for an engagement, so a report
	// can aggregate all of its findings.
	ByEngagement(engagementID string) []Outcome
	// Version changes whenever an outcome of the engagement is saved, so derived
	// views (findings, risk) can be cached until the next change.
	Version(engagementID string) uint64
}

// Processor runs a single job to completion. It holds no per-job state, so it
// is safe to share across worker goroutines.
type Processor struct {
	reg   *module.Registry
	store engagement.Store
	auth  AuthProvider
	keys  KeySource
	tor   TorProvider
}

// NewProcessor wires a processor to the module registry and engagement store.
func NewProcessor(reg *module.Registry, store engagement.Store) *Processor {
	return &Processor{reg: reg, store: store}
}

// WithAuth sets the provider that supplies an engagement's authenticated
// session, so probes run behind a login when the workspace has stored a
// credential. It returns the processor for chaining. A processor with no
// provider runs every probe anonymously, exactly as before.
func (p *Processor) WithAuth(a AuthProvider) *Processor {
	p.auth = a
	return p
}

// Process runs one job: it loads the engagement, refuses if it cannot run,
// filters targets through the scope gate (logging each denial), runs the
// module on the survivors, and records results in the audit log.
func (p *Processor) Process(ctx context.Context, job queue.Job) Outcome {
	return p.ProcessWithProgress(ctx, job, nil)
}

// progressSnapshotEvery throttles snapshots published only because a module
// reported progress: a port scan can count thousands of steps a second, and
// each snapshot copies the results so far.
const progressSnapshotEvery = 500 * time.Millisecond

// ProcessWithProgress runs one job and, if progress is non-nil, publishes an
// in-flight snapshot of the outcome as the gate decides, as each result is
// emitted, and (at most every progressSnapshotEvery) as the module reports
// its step count. Each snapshot is an independent copy, safe to hand to a concurrent
// reader, so a client polling GetJob sees allowed/denied targets and results
// accumulate live. progress is never called with the final outcome — the caller
// records that itself.
func (p *Processor) ProcessWithProgress(ctx context.Context, job queue.Job, progress func(Outcome)) Outcome {
	out := Outcome{
		JobID:      job.ID,
		Engagement: job.EngagementID,
		Module:     job.Module,
		StartedAt:  time.Now(),
	}
	finish := func() Outcome {
		out.FinishedAt = time.Now()
		out.CurrentCapability = ""
		return out
	}
	// mu guards out while the module runs: results arrive on the collector
	// goroutine, progress on the module's own goroutines.
	var mu sync.Mutex
	var lastSnapshot time.Time
	ran := false // set once Run returns; later progress reports are dropped
	// snapshot publishes the current (in-flight) outcome. The caller holds mu
	// (or no other goroutine is running yet). The slices are only ever
	// appended to, and elements already published are never rewritten, so a
	// snapshot can share the backing arrays: capping each slice at its length
	// (the three-index slice) means a later append can never show through it.
	// That makes a snapshot O(1) instead of a copy of every result so far,
	// which was quadratic in the size of the job.
	snapshot := func() {
		if progress == nil {
			return
		}
		lastSnapshot = time.Now()
		cp := out
		cp.Results = out.Results[:len(out.Results):len(out.Results)]
		cp.Allowed = out.Allowed[:len(out.Allowed):len(out.Allowed)]
		cp.Denied = out.Denied[:len(out.Denied):len(out.Denied)]
		if out.Progress != nil {
			p := *out.Progress
			cp.Progress = &p
		}
		progress(cp)
	}

	eng, ok := p.store.Get(job.EngagementID)
	if !ok {
		out.Error = fmt.Sprintf("engagement %q not found", job.EngagementID)
		return finish()
	}
	// Persist the engagement's audit trail after the job: every path below
	// appends to eng.Audit, and a persistent store needs those flushed to disk.
	defer func() { _ = p.store.Save(eng) }()
	if ok, reason := eng.CanRun(); !ok {
		eng.Audit.Append(job.Actor, "job-refused", job.Module, reason)
		out.Error = reason
		return finish()
	}
	mod, ok := p.reg.Get(job.Module)
	if !ok {
		eng.Audit.Append(job.Actor, "job-refused", job.Module, "unknown module")
		out.Error = fmt.Sprintf("unknown module %q", job.Module)
		return finish()
	}
	// The adaptive loop runs other modules itself, so it gets the engagement's
	// stored level, overriding anything the job carried.
	if params, err := technique.WithEngagementLevel(job.Module, job.Params, eng.TestLevel()); err != nil {
		eng.Audit.Append(job.Actor, "job-refused", job.Module, "bad params: "+err.Error())
		out.Error = fmt.Sprintf("bad params for %q: %v", job.Module, err)
		return finish()
	} else {
		job.Params = params
	}
	// Fill provider keys the workspace stored in Settings (breachintel,
	// darkintel). Only field names are audited, never values.
	if params, filled, err := injectOSINTKeys(job.Module, eng.TenantID, job.Params, p.keys); err != nil {
		eng.Audit.Append(job.Actor, "job-refused", job.Module, "bad params: "+err.Error())
		out.Error = fmt.Sprintf("bad params for %q: %v", job.Module, err)
		return finish()
	} else if len(filled) > 0 {
		job.Params = params
		eng.Audit.Append(job.Actor, "provider-keys-applied", job.Module, strings.Join(filled, ", "))
	}
	if params, note, err := injectTorProxy(ctx, job.Module, job.Params, p.tor); err == nil && note != "" {
		job.Params = params
		eng.Audit.Append(job.Actor, "tor-engine", job.Module, note)
	}
	// Apply per-job parameters to modules that accept them. The returned,
	// configured instance is used for this job only.
	if len(job.Params) > 0 {
		if cfg, isCfg := mod.(module.Configurable); isCfg {
			configured, err := cfg.WithParams(job.Params)
			if err != nil {
				eng.Audit.Append(job.Actor, "job-refused", job.Module, "bad params: "+err.Error())
				out.Error = fmt.Sprintf("bad params for %q: %v", job.Module, err)
				return finish()
			}
			mod = configured
		}
	}

	// The permission gate, enforced by the engine.
	now := time.Now()
	allowed := make([]module.Target, 0, len(job.Targets))
	for _, t := range job.Targets {
		if ok, reason := eng.Scope.AllowAt(t, now); ok {
			allowed = append(allowed, t)
		} else {
			out.Denied = append(out.Denied, Denial{Target: t, Reason: reason})
			eng.Audit.Append(job.Actor, "scope-denied", t.String(), reason)
		}
	}
	out.Allowed = allowed

	// The consent gate. A test above safe proof runs only when the engagement's
	// test intensity allows its level, and an intrusive one only with a recorded,
	// single-use approval for every target it will touch. The dispatch handlers
	// check the same first; this is the check that cannot be skipped.
	level, err := technique.LevelForJob(p.reg, job.Module, job.Params)
	if err != nil {
		eng.Audit.Append(job.Actor, "job-refused", job.Module, "consent level unknown: "+err.Error())
		out.Error = err.Error()
		return finish()
	}
	approvals, err := eng.ConsentGate(job.Module, level, allowed, job.ID)
	if err != nil {
		eng.Audit.Append(job.Actor, "job-refused", job.Module, err.Error())
		out.Error = err.Error()
		return finish()
	}
	consentNote := consentData(level, approvals, p.reg, job.Module)

	eng.Audit.Append(job.Actor, "job-started", job.Module,
		fmt.Sprintf("%d allowed, %d denied", len(allowed), len(out.Denied)))
	// Publish the gate decision immediately: a live view shows allowed/denied
	// targets before the first result lands.
	snapshot()

	// Run the module, collecting results off a channel.
	results := make(chan module.Result, 64)
	var collectWG sync.WaitGroup
	collectWG.Add(1)
	go func() {
		defer collectWG.Done()
		for r := range results {
			// Pair every finding with the blue team's structured answer (how to
			// fix / prevent / detect / verify + ATT&CK mitigations), derived from
			// its technique and issue key. One seam covers every module.
			if r.Kind == "finding" {
				remediation.Enrich(r.Data, r.Technique)
			}
			// A result of an approved intrusive test carries who allowed it.
			if consentNote != nil {
				if r.Data == nil {
					r.Data = map[string]any{}
				}
				r.Data["consent"] = consentNote
			}
			mu.Lock()
			out.Results = append(out.Results, r)
			out.CurrentCapability = r.Capability
			// Publish partial results as they arrive.
			snapshot()
			mu.Unlock()
		}
	}()

	// Let the module count its steps. Updates are cheap (a copy under mu);
	// only the occasional one publishes a snapshot.
	runCtx := module.WithProgress(ctx, func(pr module.Progress) {
		mu.Lock()
		defer mu.Unlock()
		if ran {
			return
		}
		out.Progress = &pr
		if time.Since(lastSnapshot) >= progressSnapshotEvery {
			snapshot()
		}
	})
	// Authenticated, stateful testing: when the workspace has stored a
	// credential for this engagement, run the module's requests as the
	// logged-in user. The session is scoped to the engagement's in-scope hosts
	// by the provider, so it is never carried off-target. A failure to build it
	// is recorded and the probe proceeds anonymously — the safe default — rather
	// than refusing the job.
	if p.auth != nil {
		if sess, serr := p.auth.SessionFor(runCtx, eng); serr != nil {
			eng.Audit.Append(job.Actor, "auth-session-skipped", job.Module, serr.Error())
		} else if sess != nil {
			runCtx = websession.WithSession(runCtx, sess)
			eng.Audit.Append(job.Actor, "auth-session", job.Module, "probing as the stored test identity")
		}
	}
	err = mod.Run(runCtx, eng.Scope, allowed, results)
	close(results)
	collectWG.Wait()
	// A module may still hold the listener after Run returns (a stray
	// goroutine); from here on out is read without mu, so drop its reports.
	mu.Lock()
	ran = true
	mu.Unlock()

	if err != nil {
		out.Error = err.Error()
		eng.Audit.Append(job.Actor, "job-error", job.Module, err.Error())
	}
	for _, r := range out.Results {
		// Forensic evidence is anchored into the hash-chained audit trail with its
		// SHA-256 and a distinct action, which is what makes the chain of custody
		// tamper-evident: the ordered record of what was ingested cannot be altered
		// without breaking the chain.
		if r.Kind == "evidence" {
			sha, _ := r.Data["sha256"].(string)
			name, _ := r.Data["name"].(string)
			eng.Audit.Append(job.Actor, "evidence-ingested", r.Target.String(),
				fmt.Sprintf("name=%s sha256=%s", name, sha))
			continue
		}
		// A finding carrying structured proof anchors its fingerprint into the
		// hash-chained audit trail, so the recorded evidence cannot be altered
		// without breaking the chain. The downloadable proof artifact references
		// this entry's seq and hash.
		if r.Kind == "finding" && r.Proof != nil {
			eng.Audit.Append(job.Actor, "proof-recorded", r.Target.String(),
				fmt.Sprintf("kind=%s claim=%s %s", r.Proof.Kind, r.Proof.Claim, r.Proof.Fingerprint))
		}
		eng.Audit.Append(job.Actor, "result", r.Target.String(),
			fmt.Sprintf("%s/%s", r.Capability, r.Kind))
	}
	// A re-check that ran against its target records whether the same claim
	// came back. A run that errored or had every target refused proves nothing
	// either way, so it leaves no entry; the job itself still reports why.
	if job.Recheck != nil && err == nil && len(allowed) > 0 {
		out.Recheck = recheckResult(job.Recheck, out.Results)
		eng.Audit.Append(job.Actor, "proof-rechecked", job.Recheck.FindingID,
			fmt.Sprintf("job=%s reproduced=%t fingerprint=%s", job.ID, out.Recheck.Reproduced, out.Recheck.Fingerprint))
	}
	eng.Audit.Append(job.Actor, "job-finished", job.Module,
		fmt.Sprintf("%d results", len(out.Results)))
	return finish()
}

// recheckResult decides whether a re-check reproduced its finding: the new run
// must emit a finding whose proof carries the same claim.
func recheckResult(rc *queue.Recheck, results []module.Result) *RecheckResult {
	res := &RecheckResult{FindingID: rc.FindingID, Claim: rc.Claim}
	if rc.Claim == "" {
		return res
	}
	for _, r := range results {
		if r.Kind == "finding" && r.Proof != nil && r.Proof.Claim == rc.Claim {
			res.Reproduced = true
			res.Fingerprint = r.Proof.Fingerprint
			return res
		}
	}
	return res
}

// Pool consumes jobs from a queue with a fixed number of workers and saves each
// outcome.
type Pool struct {
	proc     *Processor
	outcomes OutcomeStore
	workers  int

	// running holds a cancel func per in-flight job, so Stop can end one job
	// (the resilience test's "Stop now") without stopping the engagement.
	mu      sync.Mutex
	running map[string]context.CancelFunc
}

// Stop cancels one running job. It reports false when the job is not running
// on this pool (already finished, or not started yet).
func (p *Pool) Stop(jobID string) bool {
	p.mu.Lock()
	cancel, ok := p.running[jobID]
	p.mu.Unlock()
	if ok {
		cancel()
	}
	return ok
}

// Running reports whether a job is in flight on this pool.
func (p *Pool) Running(jobID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.running[jobID]
	return ok
}

func (p *Pool) track(jobID string, cancel context.CancelFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running == nil {
		p.running = make(map[string]context.CancelFunc)
	}
	p.running[jobID] = cancel
}

func (p *Pool) untrack(jobID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.running, jobID)
}

// NewPool builds a pool of n workers.
func NewPool(proc *Processor, outcomes OutcomeStore, n int) *Pool {
	if n < 1 {
		n = 1
	}
	return &Pool{proc: proc, outcomes: outcomes, workers: n}
}

// Run starts the workers and blocks until ctx is cancelled or jobs closes.
func (p *Pool) Run(ctx context.Context, jobs <-chan queue.Job) {
	var wg sync.WaitGroup
	for i := 0; i < p.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobs:
					if !ok {
						return
					}
					// Save in-flight snapshots so GetJob can serve live partial
					// results, then save the final outcome.
					jobCtx, cancel := context.WithCancel(ctx)
					p.track(job.ID, cancel)
					p.outcomes.Save(p.proc.ProcessWithProgress(jobCtx, job, p.outcomes.Save))
					p.untrack(job.ID)
					cancel()
				}
			}
		}()
	}
	wg.Wait()
}

// Estimator is an optional interface an OutcomeStore implements when it can
// say how long a running job has left.
type Estimator interface {
	Estimate(o Outcome, now time.Time) eta.Estimate
}

// MemOutcomes is the in-memory OutcomeStore. Outcomes are indexed by
// engagement (newest first), so an engagement's views cost O(its own jobs)
// rather than a scan of every outcome on the server, and each engagement
// carries a version that bumps on every save, which lets read paths cache what
// they derive from its outcomes. It also keeps how long recent jobs of each
// module took, to estimate the time left on running ones.
type MemOutcomes struct {
	mu       sync.RWMutex
	m        map[string]Outcome
	byEng    map[string][]string // engagement -> job ids, newest StartedAt first
	versions map[string]uint64   // engagement -> bumps on every Save
	history  *eta.History
}

// NewMemOutcomes returns an empty outcome store.
func NewMemOutcomes() *MemOutcomes {
	return &MemOutcomes{
		m:        make(map[string]Outcome),
		byEng:    make(map[string][]string),
		versions: make(map[string]uint64),
		history:  eta.NewHistory(),
	}
}

// Save stores an outcome by job id. A finished, successful job's duration is
// added to the module's history.
func (s *MemOutcomes) Save(o Outcome) {
	s.mu.Lock()
	prev, existed := s.m[o.JobID]
	s.save(o, prev, existed)
	s.mu.Unlock()
	if !o.Running() && o.Error == "" && !(existed && !prev.Running()) {
		s.history.Record(o.Module, len(o.Allowed), o.FinishedAt.Sub(o.StartedAt))
	}
}

func (s *MemOutcomes) save(o, prev Outcome, existed bool) {
	s.m[o.JobID] = o
	s.versions[o.Engagement]++
	if existed && prev.Engagement == o.Engagement && prev.StartedAt.Equal(o.StartedAt) {
		return // an in-flight snapshot or the final outcome of a known job
	}
	if existed {
		s.unindex(prev.Engagement, o.JobID)
		s.versions[prev.Engagement]++
	}
	ids := s.byEng[o.Engagement]
	// Insert keeping newest first; new jobs almost always land at the front.
	i := sort.Search(len(ids), func(i int) bool { return !s.m[ids[i]].StartedAt.After(o.StartedAt) })
	ids = append(ids, "")
	copy(ids[i+1:], ids[i:])
	ids[i] = o.JobID
	s.byEng[o.Engagement] = ids
}

// Estimate returns how long o has left at now.
func (s *MemOutcomes) Estimate(o Outcome, now time.Time) eta.Estimate {
	if !o.Running() {
		return eta.Estimate{State: eta.Done}
	}
	return s.history.Estimate(o.Module, len(o.Allowed), now.Sub(o.StartedAt), o.Progress)
}

func (s *MemOutcomes) unindex(eng, jobID string) {
	ids := s.byEng[eng]
	for i, id := range ids {
		if id == jobID {
			s.byEng[eng] = append(ids[:i], ids[i+1:]...)
			return
		}
	}
}

func (s *MemOutcomes) Get(jobID string) (Outcome, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.m[jobID]
	return o, ok
}

func (s *MemOutcomes) ByEngagement(engagementID string) []Outcome {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.byEng[engagementID]
	out := make([]Outcome, len(ids))
	for i, id := range ids {
		out[i] = s.m[id]
	}
	return out
}

// Version reports a counter that changes whenever any outcome of the
// engagement is saved. Callers use it to tell whether something derived from
// ByEngagement is still current.
func (s *MemOutcomes) Version(engagementID string) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.versions[engagementID]
}

// consentData is the record an approved intrusive test's results carry, so a
// finding shows who allowed it, how and when. Nil below intrusive.
func consentData(level module.ConsentLevel, approvals []engagement.Approval, reg *module.Registry, mod string) map[string]any {
	if level < module.LevelIntrusive || len(approvals) == 0 {
		return nil
	}
	a := approvals[0]
	who := make([]string, 0, len(approvals))
	seen := map[string]bool{}
	for _, x := range approvals {
		if !seen[x.ApprovedBy] {
			seen[x.ApprovedBy] = true
			who = append(who, x.ApprovedBy)
		}
	}
	note := map[string]any{
		"level":      "intrusive",
		"who":        strings.Join(who, ", "),
		"at":         a.ApprovedAt.Format(time.RFC3339),
		"approvalId": a.ID,
	}
	if a.How != "" {
		note["how"] = a.How
	}
	if t, ok := technique.Describe(reg, mod); ok {
		note["action"] = t.Action
	}
	return note
}
