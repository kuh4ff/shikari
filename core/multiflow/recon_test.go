package multiflow

import (
	"strings"
	"testing"
)

// Representative (target, attrs) per recon variant: the shape
// its trigger signal actually carries.
func reconFixture(flowID string) (string, map[string]string) {
	switch flowID {
	case "subfinder.f4-source-targeted":
		return "example.com", map[string]string{"sources": "crtsh,chaos"}
	case "subfinder.f5-multi-root-estate":
		return "example.com", map[string]string{"roots": "example.com,example.org"}
	case "dnsx.f5-brute":
		return "example.com", map[string]string{"wordlist": "wordlists/subs.txt"}
	case "httpx.auth-delta", "katana.auth-recrawl":
		return "app.example.com", map[string]string{"session": "own", "url": "https://app.example.com/"}
	case "httpx.f2-non-standard-web-ports":
		return "app.example.com", map[string]string{"ports": "8443,9000"}
	default:
		if strings.HasPrefix(flowID, "subfinder.") || strings.HasPrefix(flowID, "dnsx.") {
			return "example.com", map[string]string{}
		}
		return "app.example.com", map[string]string{"url": "https://app.example.com/"}
	}
}

func TestReconVariantsDistinctSeeded20(t *testing.T) {
	vars := ReconVariants()
	if len(vars) != 20 {
		t.Fatalf("ReconVariants = %d, want 20 distinct seeded flows", len(vars))
	}
	seen := map[string]bool{}
	perTool := map[string]int{}
	gates := map[string]int{}
	for _, v := range vars {
		if seen[v.FlowID] {
			t.Fatalf("duplicate FlowID %s", v.FlowID)
		}
		seen[v.FlowID] = true
		perTool[v.Tool]++
		gates[v.Gate]++
		if len(v.TriggerKinds) == 0 || len(v.Produces) == 0 {
			t.Fatalf("%s missing trigger/produces", v.FlowID)
		}
	}
	for _, tool := range []string{"subfinder", "dnsx", "httpx", "katana"} {
		if perTool[tool] != 5 {
			t.Fatalf("%s variants = %d, want 5", tool, perTool[tool])
		}
	}
	// Seeded gates: auto except dnsx.f5-brute approve:bruteforce;
	// own-session precondition as gate session:own (2 flows).
	if gates[""] != 17 || gates["approve:bruteforce"] != 1 || gates["session:own"] != 2 {
		t.Fatalf("gate hisaab = %v, want auto17 bruteforce1 session2", gates)
	}
}

func TestBuildReconArgvPairwiseDistinct(t *testing.T) {
	argvByFlow := map[string]string{}
	for _, v := range ReconVariants() {
		target, attrs := reconFixture(v.FlowID)
		argv, err := BuildReconArgv(v.FlowID, target, attrs, 5)
		if err != nil {
			t.Fatalf("%s argv: %v", v.FlowID, err)
		}
		if argv[0] != v.Tool {
			t.Fatalf("%s argv[0]=%s want %s", v.FlowID, argv[0], v.Tool)
		}
		joined := strings.Join(argv, "\x00")
		for other, otherArgv := range argvByFlow {
			if joined == otherArgv {
				t.Fatalf("argv collapse: %s == %s (%v)", v.FlowID, other, argv)
			}
		}
		argvByFlow[v.FlowID] = joined
		// Rate cap present in every argv (all four tools take -rl).
		found := false
		for i, a := range argv {
			if a == "-rl" && i+1 < len(argv) && argv[i+1] == "5" {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s argv missing -rl 5 rate cap: %v", v.FlowID, argv)
		}
	}
	if len(argvByFlow) != 20 {
		t.Fatalf("distinct argv = %d, want 20", len(argvByFlow))
	}
}

func TestBuildReconArgvFailClosed(t *testing.T) {
	cases := []struct {
		flow, target string
		attrs        map[string]string
	}{
		{"subfinder.passive-union", "-all", nil},                        // flag smuggling
		{"subfinder.passive-union", "example.com;id", nil},              // injection
		{"subfinder.passive-union", "a.example.com,b.example.com", nil}, // multi into single
		{"subfinder.f5-multi-root-estate", "example.com", map[string]string{"roots": "example.com"}},
		{"subfinder.f4-source-targeted", "example.com", nil}, // sources missing
		{"subfinder.f4-source-targeted", "example.com", map[string]string{"sources": "-all"}},
		{"dnsx.resolve-gate", "--help", nil},
		{"dnsx.f5-brute", "example.com", nil}, // wordlist missing
		{"dnsx.f5-brute", "example.com", map[string]string{"wordlist": "-oProxy"}},
		{"httpx.live-fingerprint", "https://user:pass@app.example.com/", nil},
		{"httpx.live-fingerprint", "file:///etc/passwd", nil},
		{"httpx.f2-non-standard-web-ports", "app.example.com", map[string]string{"ports": "0,99999"}},
		{"httpx.f2-non-standard-web-ports", "app.example.com", nil},
		{"httpx.auth-delta", "app.example.com", nil}, // session bina fake run nahi
		{"katana.auth-recrawl", "app.example.com", map[string]string{"session": "missing"}},
		{"katana.standard-unauth", "-headless", nil},
		{"katana.standard-unauth", "https://app.example.com/ -o /tmp/x", nil},
		{"recon.unknown", "example.com", nil},
	}
	for _, c := range cases {
		if argv, err := BuildReconArgv(c.flow, c.target, c.attrs, 5); err == nil {
			t.Fatalf("%s target=%q attrs=%v built argv %v, want fail-closed error",
				c.flow, c.target, c.attrs, argv)
		}
	}
	// Auth argv carries placeholder only, never a secret.
	argv, err := BuildReconArgv("katana.auth-recrawl", "app.example.com",
		map[string]string{"session": "own"}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argv, " "), SessionHeaderPlaceholder) {
		t.Fatalf("auth argv missing placeholder: %v", argv)
	}
	// Rate <= 0 derives safest rate.
	argv, err = BuildReconArgv("subfinder.passive-union", "example.com", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argv, " "), "-rl 1") {
		t.Fatalf("rate 0 argv = %v, want -rl 1", argv)
	}
}

// Observe-mode job hisaab over a representative signal set:
// every job terminal, auth/brute blocked named, same input
// deduped on re-seed, changed input (new port set) re-runs.
func TestReconObserveHisaabAndDedup(t *testing.T) {
	wl := New(ReconVariants(), Options{Budget: 200, Observe: true})
	sigs := []Signal{
		{Kind: "scope.root", Target: "example.com", Attrs: map[string]string{"scope": "root", "roots": "example.com"}},
		{Kind: "host.candidate", Target: "example.com", Attrs: map[string]string{"scope": "root"}},
		{Kind: "host.candidate", Target: "app.example.com", Attrs: map[string]string{"scope": "host"}},
		{Kind: "host.resolved", Target: "app.example.com", Attrs: map[string]string{"cname": "app.hosting.net", "ips": "1"}},
		{Kind: "host.live", Target: "app.example.com", Attrs: map[string]string{"live": "true", "session": "missing", "redirect": "true", "pivot": "true", "knownfiles": "true", "url": "https://app.example.com/"}},
		{Kind: "host.interesting", Target: "app.example.com", Attrs: map[string]string{"reason": "login-service:ssh"}},
		{Kind: "port.open", Target: "app.example.com", Attrs: map[string]string{"scope": "host", "web": "nonstandard", "ports": "9000"}},
		{Kind: "surface.spa", Target: "app.example.com", Attrs: map[string]string{"tech": "react"}},
		{Kind: "js.bundle", Target: "app.example.com", Attrs: map[string]string{"count": "7"}},
		{Kind: "yield.thin", Target: "example.com", Attrs: map[string]string{"endpoints": "2"}},
	}
	runnerCalled := false
	runner := func(Job) Result { runnerCalled = true; return Result{} }
	wl.Seed(sigs...)
	recs := wl.Run(runner)
	if runnerCalled {
		t.Fatal("observe mode called runner")
	}
	byFlow := map[string]Record{}
	for _, r := range recs {
		byFlow[r.Job.FlowID] = r
	}
	// Blocked named: brute (approve) + both auth (session).
	for flow, reason := range map[string]string{
		"dnsx.f5-brute":       "approve-required:approve:bruteforce",
		"httpx.auth-delta":    "approve-required:session:own",
		"katana.auth-recrawl": "approve-required:session:own",
	} {
		r, ok := byFlow[flow]
		if !ok || r.State != StateBlocked || r.Reason != reason {
			t.Fatalf("%s record = %+v ok=%v, want blocked %s", flow, r, ok, reason)
		}
	}
	// Observed: the auto variants the facts trigger.
	for _, flow := range []string{
		"subfinder.passive-union", "subfinder.all-sources-deep",
		"dnsx.resolve-gate", "dnsx.cname-takeover-map",
		"dnsx.f3-wildcard-detection", "dnsx.f4-record-sweep",
		"httpx.live-fingerprint", "httpx.f2-non-standard-web-ports",
		"httpx.f3-redirect-mapping", "httpx.f4-pivot-fingerprints",
		"katana.standard-unauth", "katana.headless-spa",
		"katana.f4-js-deep", "katana.f5-known-files-sweep",
	} {
		r, ok := byFlow[flow]
		if !ok {
			t.Fatalf("%s no record (records=%d)", flow, len(recs))
		}
		if r.State != StateObserved && r.State != StateSuperseded {
			t.Fatalf("%s state=%s reason=%s, want observed/superseded", flow, r.State, r.Reason)
		}
	}
	// f4-source-targeted / f3-recursive / f5-multi-root: no
	// trigger fact in this fixture, no job (named producer
	// limits, not fake jobs).
	for _, flow := range []string{
		"subfinder.f4-source-targeted", "subfinder.f3-recursive-zones",
		"subfinder.f5-multi-root-estate",
	} {
		if _, ok := byFlow[flow]; ok {
			t.Fatalf("%s job bana bina trigger fact ke", flow)
		}
	}
	// Re-seed same facts: observed jobs dedup, blocked retry
	// (still blocked, honest), nothing re-observed.
	before := len(wl.Records())
	wl.Seed(sigs...)
	recs2 := wl.Run(runner)
	_ = before
	for _, r := range recs2 {
		if r.State == StateObserved {
			t.Fatalf("same input re-observed: %s", r.Job.FlowID)
		}
	}
	// Changed input: new non-standard port set re-triggers f2.
	wl.Seed(Signal{Kind: "port.open", Target: "app.example.com",
		Attrs: map[string]string{"scope": "host", "web": "nonstandard", "ports": "9000,10000"}})
	recs3 := wl.Run(runner)
	found := false
	for _, r := range recs3 {
		if r.Job.FlowID == "httpx.f2-non-standard-web-ports" && r.State == StateObserved {
			found = true
		}
	}
	if !found {
		t.Fatalf("changed port set did not re-trigger f2: %v", recs3)
	}
}
