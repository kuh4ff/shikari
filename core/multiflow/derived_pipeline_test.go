package multiflow

// Pipeline lane (25 Dec 2026): port.changed / run.degraded
// derived producers mint nmap.verify-recheck exactly once.

import (
	"fmt"
	"strings"
	"testing"
)

func TestPipelineDerivedPortChangedRecheck(t *testing.T) {
	wl := New(AllVariants(), Options{
		Approved: map[string]bool{"approve:portscan": true},
	})
	seed := func(ports string) Signal {
		return Signal{Kind: "port.open", Target: "api.example.test",
			Attrs: map[string]string{"scope": "host", "ports": ports, "proto": "tcp"}}
	}
	wl.Seed(seed("80,443"))
	wl.Run(func(job Job) Result { return Result{} })
	for _, r := range wl.Records() {
		if r.Job.FlowID == "nmap.verify-recheck" {
			t.Fatalf("verify-recheck minted on baseline set: %+v", r)
		}
	}
	wl.Seed(seed("443,80"))
	wl.Run(func(job Job) Result { return Result{} })
	wl.Seed(seed("80,8443"))
	ran := 0
	wl.Run(func(job Job) Result {
		if job.FlowID == "nmap.verify-recheck" {
			ran++
			if job.TriggerKind != "port.changed" || job.Attrs["ports"] != "443,8443" ||
				job.Attrs["prev_ports"] != "80,443" || job.Attrs["new_ports"] != "80,8443" {
				t.Fatalf("verify-recheck attrs wrong: %+v", job)
			}
			argv, err := BuildNmapArgv(job.FlowID, job.Target, job.Attrs["ports"], "", 5)
			if err != nil || !strings.Contains(strings.Join(argv, " "), "-p 443,8443") {
				t.Fatalf("verify-recheck argv %v err %v", argv, err)
			}
		}
		return Result{}
	})
	if ran != 1 {
		t.Fatalf("verify-recheck ran %d times, want 1; records=%d", ran, len(wl.Records()))
	}
}

func TestPipelineDerivedRunDegradedRecheckOnce(t *testing.T) {
	wl := New(AllVariants(), Options{
		Approved: map[string]bool{"approve:portscan": true},
	})
	wl.Seed(Signal{Kind: "host.live", Target: "api.example.test",
		Attrs: map[string]string{"live": "true", "naabu": "empty", "host": "api.example.test"}})
	rechecks := 0
	wl.Run(func(job Job) Result {
		switch job.FlowID {
		case "nmap.top1000-sweep":
			return Result{Err: fmt.Errorf("timeout after 900s, partial")}
		case "nmap.verify-recheck":
			rechecks++
			if job.TriggerKind != "run.degraded" {
				t.Fatalf("recheck trigger %q", job.TriggerKind)
			}
			return Result{Err: fmt.Errorf("still timeout")}
		}
		return Result{}
	})
	if rechecks != 1 {
		t.Fatalf("verify-recheck ran %d, want exactly 1 (one retry)", rechecks)
	}
	// Degraded-but-ran port producer also mints, signals kept.
	wl3 := New(AllVariants(), Options{
		Approved: map[string]bool{"approve:portscan": true},
	})
	wl3.Seed(Signal{Kind: "host.live", Target: "api.example.test",
		Attrs: map[string]string{"live": "true", "naabu": "empty", "host": "api.example.test"}})
	rechecks = 0
	wl3.Run(func(job Job) Result {
		if job.FlowID == "nmap.top1000-sweep" {
			return Result{Degraded: "timeout, partial output",
				Signals: []Signal{{Kind: "port.open", Target: job.Target,
					Attrs: map[string]string{"scope": "host", "ports": "80"}}}}
		}
		if job.FlowID == "nmap.verify-recheck" {
			rechecks++
		}
		return Result{}
	})
	if rechecks != 1 {
		t.Fatalf("degraded-ran verify-recheck ran %d, want 1", rechecks)
	}
	// Non-port job failure mints no run.degraded.
	wl2 := New(AllVariants(), Options{
		Approved: map[string]bool{"approve:payloads": true, "approve:portscan": true},
	})
	wl2.Seed(Signal{Kind: "host.live", Target: "api.example.test",
		Attrs: map[string]string{"live": "true", "tech": "wordpress", "host": "api.example.test",
			"url": "https://api.example.test"}})
	wl2.Run(func(job Job) Result {
		if job.Tool == "katana" || job.Tool == "nuclei" {
			return Result{Err: fmt.Errorf("parse degraded")}
		}
		return Result{}
	})
	for _, r := range wl2.Records() {
		if r.Job.FlowID == "nmap.verify-recheck" {
			t.Fatalf("non-port failure minted verify-recheck: %+v", r)
		}
	}
}
