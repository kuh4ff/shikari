package multiflow

import (
	"strings"
	"testing"
)

// Every nmap variant builds a distinct argv; exact carries the
// trigger's own port set, scripted only allowlisted scripts.
func TestNmapVariantArgvDistinct(t *testing.T) {
	cases := map[string]struct {
		ports, service string
		want           []string
	}{
		"nmap.fast-top20":         {"", "", []string{"--top-ports", "20"}},
		"nmap.top1000-sweep":      {"", "", []string{"--top-ports", "1000"}},
		"nmap.exact-port-version": {"443,22,80,22", "", []string{"-p", "22,80,443"}},
		"nmap.udp-top20":          {"", "", []string{"-sU", "--top-ports", "20"}},
		"nmap.scripted-service":   {"22", "ssh", []string{"-p", "22", "--script", "ssh-hostkey,ssh-auth-methods"}},
		"nmap.f5-os-guess":        {"80,443", "", []string{"-O", "-p", "80,443"}},
		"nmap.full-tcp":           {"", "", []string{"-p-"}},
		"nmap.verify-recheck":     {"8080", "", []string{"-p", "8080"}},
	}
	seen := map[string]string{}
	for flow, c := range cases {
		argv, err := BuildNmapArgv(flow, "example.com", c.ports, c.service, 5)
		if err != nil {
			t.Fatalf("%s: %v", flow, err)
		}
		joined := strings.Join(argv, " ")
		for _, w := range c.want {
			if !strings.Contains(joined, w) {
				t.Fatalf("%s argv %q missing %q", flow, joined, w)
			}
		}
		if argv[len(argv)-1] != "example.com" || !strings.Contains(joined, "--max-rate 5") {
			t.Fatalf("%s argv shape wrong: %q", flow, joined)
		}
		// exact and verify share shape by design (same scan,
		// different trigger); every other pair must differ.
		if flow != "nmap.verify-recheck" {
			if prev, dup := seen[joined]; dup {
				t.Fatalf("%s argv identical to %s: %q", flow, prev, joined)
			}
			seen[joined] = flow
		}
	}
	// top20 must not carry -p, exact must not carry --top-ports.
	fast, _ := BuildNmapArgv("nmap.fast-top20", "example.com", "", "", 5)
	if strings.Contains(strings.Join(fast, " "), " -p ") {
		t.Fatalf("fast-top20 must not pin ports: %v", fast)
	}
}

func TestNmapArgvRejectsUnsafe(t *testing.T) {
	for _, tc := range []struct{ flow, host, ports, service string }{
		{"nmap.exact-port-version", "example.com", "", ""},          // no port set
		{"nmap.exact-port-version", "example.com", "0,70000", ""},   // out of range
		{"nmap.exact-port-version", "-oX/tmp/x", "80", ""},          // flag host
		{"nmap.exact-port-version", "a.com;id", "80", ""},           // shell host
		{"nmap.scripted-service", "example.com", "22", "vuln"},      // category as service
		{"nmap.scripted-service", "example.com", "22", "telnet"},    // no allowlist
		{"nmap.scripted-service", "example.com", "22", "ssh,brute"}, // smuggled script
		{"nmap.unknown", "example.com", "80", ""},
	} {
		if argv, err := BuildNmapArgv(tc.flow, tc.host, tc.ports, tc.service, 5); err == nil {
			t.Fatalf("%+v must error, got %v", tc, argv)
		}
	}
	// Allowlist itself never contains dangerous categories.
	for svc, scripts := range ScriptAllowlist {
		for _, s := range scripts {
			for _, bad := range []string{"vuln", "brute", "exploit", "dos", "fuzzer"} {
				if strings.Contains(s, bad) {
					t.Fatalf("allowlist %s contains %s", svc, s)
				}
			}
		}
	}
}

func TestNaabuVariantArgvDistinct(t *testing.T) {
	seen := map[string]string{}
	for _, flow := range []string{"naabu.top100-sweep", "naabu.top1000-sweep", "naabu.full-ports", "naabu.f5-udp"} {
		argv, err := BuildNaabuArgv(flow, "example.com", 5)
		if err != nil {
			t.Fatalf("%s: %v", flow, err)
		}
		joined := strings.Join(argv, " ")
		if prev, dup := seen[joined]; dup {
			t.Fatalf("%s identical to %s", flow, prev)
		}
		seen[joined] = flow
	}
	if _, err := BuildNaabuArgv("naabu.top100-sweep", "-host", 5); err == nil {
		t.Fatal("flag host must error")
	}
}

func TestPilotTableIntegrity(t *testing.T) {
	vars := PilotVariants()
	if len(vars) != 12 {
		t.Fatalf("pilot variants = %d, want 12 (nmap 8 + naabu 4)", len(vars))
	}
	ids := map[string]bool{}
	gated := 0
	for _, v := range vars {
		if ids[v.FlowID] {
			t.Fatalf("duplicate flow %s", v.FlowID)
		}
		ids[v.FlowID] = true
		if v.Gate == "approve:portscan" {
			gated++
		} else if v.Gate != "" {
			t.Fatalf("%s unexpected gate %q", v.FlowID, v.Gate)
		}
		if len(v.TriggerKinds) == 0 || len(v.Produces) == 0 {
			t.Fatalf("%s missing trigger/produces", v.FlowID)
		}
	}
	if gated != 6 {
		t.Fatalf("approve:portscan variants = %d, want 6", gated)
	}
}

// Observe mode: jobs accounted, runner never called, gated
// jobs still blocked, re-seed dedups.
func TestObserveModeAccountsWithoutRunning(t *testing.T) {
	w := New(PilotVariants(), Options{Observe: true})
	sigs := []Signal{
		{Kind: "host.live", Target: "example.com", Attrs: map[string]string{"live": "true", "naabu": "empty"}},
		{Kind: "port.open", Target: "example.com", Attrs: map[string]string{"scope": "host", "ports": "22,443"}},
		{Kind: "service.identified", Target: "example.com", Attrs: map[string]string{"service": "ssh", "port": "22"}},
	}
	w.Seed(sigs...)
	ran := 0
	recs := w.Run(func(Job) Result { ran++; return Result{} })
	if ran != 0 {
		t.Fatalf("observe called runner %d times", ran)
	}
	byFlow := map[string]State{}
	for _, r := range recs {
		byFlow[r.Job.FlowID] = r.State
	}
	// top1000 (contradiction) supersedes fast-top20 + naabu top100
	// stays observed (different tool), exact observed, scripted blocked.
	if byFlow["nmap.top1000-sweep"] != StateObserved {
		t.Fatalf("top1000 = %s, want observed (%v)", byFlow["nmap.top1000-sweep"], byFlow)
	}
	if byFlow["nmap.fast-top20"] != StateSuperseded {
		t.Fatalf("fast = %s, want superseded", byFlow["nmap.fast-top20"])
	}
	if byFlow["nmap.exact-port-version"] != StateObserved {
		t.Fatalf("exact = %s, want observed", byFlow["nmap.exact-port-version"])
	}
	if byFlow["nmap.scripted-service"] != StateBlocked {
		t.Fatalf("scripted = %s, want blocked (no approve)", byFlow["nmap.scripted-service"])
	}
	// Re-seed same facts: observed dedups, blocked retries as blocked.
	before := len(w.Records())
	w.Seed(sigs...)
	w.Run(func(Job) Result { ran++; return Result{} })
	deduped := 0
	for _, r := range w.Records()[before:] {
		if r.State == StateDeduped {
			deduped++
		}
		if r.State == StateRan {
			t.Fatalf("observe produced ran record: %+v", r)
		}
	}
	if deduped == 0 {
		t.Fatalf("re-seed must dedup observed jobs, got %v", w.Records()[before:])
	}
}
