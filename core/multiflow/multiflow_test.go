package multiflow

import (
	"errors"
	"testing"
	"time"
)

func find(recs []Record, flow string) []Record {
	var out []Record
	for _, r := range recs {
		if r.Job.FlowID == flow {
			out = append(out, r)
		}
	}
	return out
}

// Same flow+target+fingerprint runs once; a changed input
// (new fingerprint) runs again. This is the audit's RC-5 fix.
func TestDedupSameInputAndRepeatOnChangedInput(t *testing.T) {
	w := New(NmapVariants(), Options{})
	ran := 0
	run := func(Job) Result { ran++; return Result{} }
	sig := Signal{Kind: "port.open", Target: "h1", Fingerprint: Fingerprint("h1", "22,80")}
	w.Seed(sig, sig) // duplicate seed
	w.Run(run)
	if ran != 1 {
		t.Fatalf("ran %d times for same input, want 1", ran)
	}
	// Dedup is recorded at seed time, the run after it.
	if got := find(w.Records(), "nmap.exact-port-version"); len(got) != 2 ||
		got[0].State != StateDeduped || got[1].State != StateRan {
		t.Fatalf("records = %+v, want deduped+ran", got)
	}
	// Input changed: a new port appeared.
	w.Seed(Signal{Kind: "port.open", Target: "h1", Fingerprint: Fingerprint("h1", "22,80,443")})
	w.Run(run)
	if ran != 2 {
		t.Fatalf("ran %d times after input change, want 2", ran)
	}
}

// Trigger/produces chain over the real nmap table:
// host.live -> fast-top20 -> port.open -> exact -> service
// -> scripted, which blocks without approve:portscan and
// runs after Approve + re-seed (blocked is retryable, and
// the journal keeps both rows).
func TestNmapChainAndApproveGate(t *testing.T) {
	w := New(NmapVariants(), Options{})
	run := func(j Job) Result {
		switch j.FlowID {
		case "nmap.fast-top20":
			return Result{Signals: []Signal{{Kind: "port.open", Target: j.Target,
				Fingerprint: Fingerprint(j.Target, "22,443")}}}
		case "nmap.exact-port-version":
			return Result{Signals: []Signal{{Kind: "service.identified", Target: j.Target,
				Fingerprint: Fingerprint(j.Target, "22/ssh"),
				Attrs:       map[string]string{"service": "ssh"}}}}
		}
		return Result{}
	}
	w.Seed(Signal{Kind: "host.live", Target: "h1",
		Attrs: map[string]string{"naabu": "missing"}})
	w.Run(run)
	scripted := find(w.Records(), "nmap.scripted-service")
	if len(scripted) != 1 || scripted[0].State != StateBlocked ||
		scripted[0].Reason != "approve-required:approve:portscan" {
		t.Fatalf("scripted = %+v, want one blocked approve-required", scripted)
	}
	if s := w.Summary(); s[StateRan] != 2 || s[StateBlocked] != 1 {
		t.Fatalf("summary = %v, want 2 ran 1 blocked", s)
	}
	// Parent provenance: exact job was triggered by fast job.
	exact := find(w.Records(), "nmap.exact-port-version")[0]
	fast := find(w.Records(), "nmap.fast-top20")[0]
	if exact.Job.ParentJobID != fast.Job.ID() || exact.Job.TriggerKind != "port.open" {
		t.Fatalf("exact parent/trigger = %q/%q", exact.Job.ParentJobID, exact.Job.TriggerKind)
	}
	// Approve, re-seed the same service signal: runs, not deduped.
	w.Approve("approve:portscan")
	w.Seed(Signal{Kind: "service.identified", Target: "h1",
		Fingerprint: Fingerprint("h1", "22/ssh"),
		Attrs:       map[string]string{"service": "ssh"}})
	w.Run(run)
	scripted = find(w.Records(), "nmap.scripted-service")
	if len(scripted) != 2 || scripted[1].State != StateRan {
		t.Fatalf("scripted after approve = %+v, want blocked then ran", scripted)
	}
}

func TestBudgetAndDeadlineDeferByName(t *testing.T) {
	// full-tcp costs 100; budget 50 defers it, named.
	w := New(NmapVariants(), Options{Budget: 50, Approved: map[string]bool{"approve:portscan": true}})
	w.Seed(Signal{Kind: "host.interesting", Target: "h1"})
	recs := w.Run(func(Job) Result { t.Fatal("runner must not run over budget"); return Result{} })
	if len(recs) != 1 || recs[0].State != StateDeferred ||
		recs[0].Reason != "budget:cost 100 > remaining 50" {
		t.Fatalf("recs = %+v", recs)
	}
	// Deadline already passed: everything deferred, nothing runs.
	now := time.Unix(1000, 0)
	w2 := New(NmapVariants(), Options{
		Deadline: now, Now: func() time.Time { return now },
	})
	w2.Seed(Signal{Kind: "port.open", Target: "h1", Fingerprint: "x"})
	recs = w2.Run(func(Job) Result { t.Fatal("runner must not run past deadline"); return Result{} })
	if len(recs) != 1 || recs[0].State != StateDeferred || recs[0].Reason != "deadline" {
		t.Fatalf("recs = %+v", recs)
	}
}

func TestSupersededQueuedAndOnEnqueue(t *testing.T) {
	variants := []Variant{
		{FlowID: "tool.wide", Tool: "tool", TriggerKinds: []string{"go"},
			Supersedes: []string{"tool.narrow"}, Priority: 10},
		{FlowID: "tool.narrow", Tool: "tool", TriggerKinds: []string{"go", "again"}},
	}
	w := New(variants, Options{})
	w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "a"})
	w.Run(func(Job) Result { return Result{} })
	if s := w.Summary(); s[StateRan] != 1 || s[StateSuperseded] != 1 {
		t.Fatalf("summary = %v, want 1 ran 1 superseded (queued narrow)", s)
	}
	// A later narrow trigger on the same target is superseded
	// on enqueue; on a different target it still runs.
	w.Seed(Signal{Kind: "again", Target: "h1", Fingerprint: "b"},
		Signal{Kind: "again", Target: "h2", Fingerprint: "b"})
	w.Run(func(Job) Result { return Result{} })
	narrow := find(w.Records(), "tool.narrow")
	if len(narrow) != 3 || narrow[1].State != StateSuperseded || narrow[2].State != StateRan {
		t.Fatalf("narrow = %+v", narrow)
	}
}

func TestMaxJobsFailedAndIterationCap(t *testing.T) {
	// MaxJobs: full-tcp capped at 3 hosts.
	w := New(NmapVariants(), Options{Approved: map[string]bool{"approve:portscan": true}})
	for _, h := range []string{"a", "b", "c", "d"} {
		w.Seed(Signal{Kind: "host.interesting", Target: h})
	}
	w.Run(func(Job) Result { return Result{} })
	if s := w.Summary(); s[StateRan] != 3 || s[StateDeferred] != 1 {
		t.Fatalf("summary = %v, want 3 ran 1 deferred (max-jobs)", s)
	}
	// Runner error is a failed terminal record, not silence.
	// A failed port-producer also mints run.degraded, which
	// triggers exactly one verify-recheck retry (derived
	// pipeline); the retry failing must not mint another.
	w2 := New(NmapVariants(), Options{})
	w2.Seed(Signal{Kind: "port.open", Target: "h1", Fingerprint: "x"})
	recs := w2.Run(func(Job) Result { return Result{Err: errors.New("boom")} })
	if len(recs) != 2 || recs[0].State != StateFailed ||
		recs[1].Job.FlowID != "nmap.verify-recheck" ||
		recs[1].Job.TriggerKind != "run.degraded" ||
		recs[1].State != StateFailed || recs[1].Job.ParentJobID == "" {
		t.Fatalf("recs = %+v", recs)
	}
	// A producer that churns fingerprints forever hits the cap
	// and the leftover queue is deferred by name.
	loop := []Variant{{FlowID: "tool.loop", Tool: "tool", TriggerKinds: []string{"tick"}}}
	w3 := New(loop, Options{MaxIterations: 5})
	n := 0
	w3.Seed(Signal{Kind: "tick", Target: "h1", Fingerprint: "0"})
	w3.Run(func(Job) Result {
		n++
		return Result{Signals: []Signal{{Kind: "tick", Target: "h1",
			Fingerprint: Fingerprint("tick", string(rune('0'+n)))}}}
	})
	if s := w3.Summary(); s[StateRan] != 5 || s[StateDeferred] != 1 {
		t.Fatalf("summary = %v, want 5 ran 1 deferred (iteration-cap)", s)
	}
}

func TestNmapTableIntegrity(t *testing.T) {
	vs := NmapVariants()
	if len(vs) != 8 {
		t.Fatalf("variants = %d, want 8", len(vs))
	}
	seen := map[string]bool{}
	gated := map[string]bool{
		"nmap.scripted-service": true, "nmap.udp-top20": true,
		"nmap.full-tcp": true, "nmap.f5-os-guess": true,
	}
	for _, v := range vs {
		if seen[v.FlowID] {
			t.Fatalf("duplicate flow %s", v.FlowID)
		}
		seen[v.FlowID] = true
		if v.Tool != "nmap" || len(v.TriggerKinds) == 0 || len(v.Produces) == 0 ||
			v.ArgvShape == "" || v.TriggerNote == "" {
			t.Fatalf("incomplete variant %+v", v)
		}
		if gated[v.FlowID] && v.Gate != "approve:portscan" {
			t.Fatalf("%s gate = %q, want approve:portscan", v.FlowID, v.Gate)
		}
		if !gated[v.FlowID] && v.Gate != "" {
			t.Fatalf("%s gate = %q, want auto", v.FlowID, v.Gate)
		}
	}
}
