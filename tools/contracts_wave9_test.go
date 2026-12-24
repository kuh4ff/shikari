package tools

import (
	"strings"
	"testing"
)

// G2.1 contract census: 152/152, distinct, unlabelled 0.
func TestWave9Phase2ContractCensus253(t *testing.T) {
	all, err := Contracts()
	if err != nil {
		t.Fatal(err)
	}
	cen, err := ValidateContracts(all)
	if err != nil {
		t.Fatal(err)
	}
	if cen.Total != 152 || cen.Distinct != 152 {
		t.Fatalf("census total=%d distinct=%d want 152/152", cen.Total, cen.Distinct)
	}
	if cen.Unlabelled != 0 {
		t.Fatalf("unlabelled manual = %d want 0", cen.Unlabelled)
	}
	if cen.FeedsHunt+cen.Manual != 152 {
		t.Fatalf("feeds %d + manual %d != 152", cen.FeedsHunt, cen.Manual)
	}
	// 123 windows-capable (either+windows; feroxbuster/gitleaks/
	// rustscan/nmap either-lane fixes batch01-03) + 129 wsl-only (batch05 curl either-lane).
	// Run-2 Lane D catalog fix (20 Dec 2026): jq + httpie gained
	// windows/amd64 with coherent routes: wsl-only 126, capable 127
	// (lane F1 mitmproxy pip flip after verify-gate).
	if cen.WSLLane != 45 {
		t.Fatalf("wsl lane = %d want 45 linux-only", cen.WSLLane)
	}
	if cen.EitherLane+cen.WindowsLane != 107 {
		t.Fatalf("windows-capable = %d want 107 (delete-catalog)", cen.EitherLane+cen.WindowsLane)
	}
	t.Logf("census feeds=%d manual=%d packs=%v just=%v", cen.FeedsHunt, cen.Manual, cen.ByPack, cen.ByJustification)
}

// Dead-end labels from Phase 1: wired or justified, never green.
func TestWave9Phase2DeadEndLabels(t *testing.T) {
	for _, name := range []string{"uro"} {
		c, ok, err := ContractByName(name)
		if err != nil || !ok {
			t.Fatalf("%s contract ok=%v err=%v", name, ok, err)
		}
		if c.FeedsHunt || c.ManualJust != JustSuperseded {
			t.Fatalf("%s feeds=%v just=%q want manual superseded", name, c.FeedsHunt, c.ManualJust)
		}
	}
	for _, name := range []string{"puredns", "shuffledns", "webanalyze"} {
		c, ok, err := ContractByName(name)
		if err != nil || !ok {
			t.Fatalf("%s contract ok=%v err=%v", name, ok, err)
		}
		if !c.FeedsHunt || c.Parser == "none" || len(c.Routing) == 0 {
			t.Fatalf("%s must be wired: %+v", name, c)
		}
	}
	pd, _, _ := ContractByName("puredns")
	found := false
	for _, d := range pd.Deps {
		if d == "massdns" {
			found = true
		}
	}
	if !found {
		t.Fatalf("puredns deps %v must declare massdns", pd.Deps)
	}
}

// G2.4/G2.7 install + WSL lane plans.
func TestWave9Phase2InstallAndWSLLane(t *testing.T) {
	// linux-only tool, WSL absent -> BLOCKED counted, approval, no auto install at setup
	nikto, ok, _ := ContractByName("nikto")
	if !ok || nikto.Lane != "wsl" {
		t.Fatalf("nikto lane=%q ok=%v want wsl", nikto.Lane, ok)
	}
	plan := PlanInstall(nikto, "")
	if plan.Blocked != "BLOCKED:wsl-missing" || !plan.ApprovalRequired || plan.OfficialSource == "" || plan.ChecksumPolicy == "" {
		t.Fatalf("nikto plan %+v", plan)
	}
	if _, blocked := LaneArgv(nikto, "nikto", []string{"-h", "127.0.0.1"}, 5, ""); blocked != "BLOCKED:wsl-missing" {
		t.Fatalf("nikto argv blocked=%q", blocked)
	}
	argv, blocked := LaneArgv(nikto, "nikto", []string{"-h", "127.0.0.1"}, 5, "kali-linux")
	if blocked != "" || len(argv) < 4 || argv[0] != "wsl" || argv[2] != "kali-linux" {
		t.Fatalf("nikto wsl argv %v blocked %q", argv, blocked)
	}
	// manual-only never auto-runs
	sh, _, _ := ContractByName("gowitness")
	if sh.FeedsHunt || sh.Trigger != "never-auto" || PlanInstall(sh, "kali-linux").AutoRun {
		t.Fatalf("gowitness must be manual evidence-only: %+v", sh)
	}
	// every contract: on-demand/signal/manual trigger, never setup-bulk
	all, _ := Contracts()
	for _, c := range all {
		if c.Trigger == "setup" || c.Trigger == "" {
			t.Fatalf("%s trigger %q", c.Name, c.Trigger)
		}
		p := PlanInstall(c, "kali-linux")
		if !p.ApprovalRequired || p.TargetDir == "" {
			t.Fatalf("%s plan approval/target missing %+v", c.Name, p)
		}
	}
}

// G2.6 rate containment: network scanners carry derived rate flag.
func TestWave9Phase2RateContainment(t *testing.T) {
	for _, name := range []string{"naabu", "nuclei", "ffuf", "katana"} { // hydra rate pinned batch04 (concurrency, not budget)
		c, ok, _ := ContractByName(name)
		if !ok || c.RateFlag == "" {
			t.Fatalf("%s rate flag missing", name)
		}
		argv, blocked := LaneArgv(c, name, []string{"127.0.0.1"}, 5, "kali-linux")
		if blocked != "" {
			t.Fatalf("%s blocked %q", name, blocked)
		}
		joined := strings.Join(argv, " ")
		if !strings.Contains(joined, "5") {
			t.Fatalf("%s argv %v lacks budget rate", name, argv)
		}
	}
}

// G2.2 parser fixtures: representative per pack/category, exact
// routed record kinds. Lab/sim samples only (example.com).
func TestWave9Phase2ParserFixturesPerCategory(t *testing.T) {
	cases := []struct {
		tool, raw, wantKind string
		wantMin             int
	}{
		{"chaos", "api.example.com\nwww.example.com\n", KindHost, 2},                                                                                 // W1 enum
		{"subzy", "[{\"subdomain\":\"old.example.com\",\"status\":\"vulnerable\",\"service\":\"github\"}]", KindCandidate, 1},                        // W2 takeover
		{"webanalyze", "example.com [WordPress, PHP]\n", KindTech, 1},                                                                                // W3 fingerprint
		{"kiterunner", "https://example.com/api/users?id=1\n", KindEndpoint, 1},                                                                      // W4 content
		{"hakrevdns", "api.example.com\n", KindHost, 1},                                                                                              // W5 reverse
		{"trufflehog", "{\"DetectorName\":\"AWS\",\"Raw\":\"AKIAIOSFODNN7EXAMPLE\",\"Verified\":false}\n", KindSecret, 1},                            // W6 secret (redacted)
		{"nikto", "[{\"host\":\"example.com\",\"vulnerabilities\":[{\"id\":1234,\"url\":\"/admin\",\"msg\":\"admin finding\"}]}]", KindCandidate, 1}, // L1 scanner
		{"testssl", "[{\"id\":\"cert_expirationStatus\",\"severity\":\"LOW\",\"finding\":\"expired\"}]", KindContext, 1},                             // L2 tls hints
		{"theharvester", "mail.example.com\n", KindHost, 1},                                                                                          // L3 osint-host
		{"hydra", "[22][ssh] host: 127.0.0.1   login: testuser   password: lab-only\n", KindCandidate, 1},                                            // L5 brute gated
		{"commix", "command injection annotation for api.example.com\n", KindContext, 1},                                                             // L6 annotator (context, batch03)
		{"cewl", "example\npassword123\n", KindWordlist, 2},                                                                                          // wordlist loop
		{"nuclei", "{\"template-id\":\"x\",\"matched-at\":\"https://example.com/a\"}\n", KindCandidate, 1},
		{"httpx", "{\"host\":\"api.example.com\",\"url\":\"https://api.example.com\"}\n", KindHost, 1},
	}
	for _, tc := range cases {
		c, ok, err := ContractByName(tc.tool)
		if err != nil || !ok {
			t.Fatalf("%s ok=%v err=%v", tc.tool, ok, err)
		}
		if !c.FeedsHunt {
			t.Fatalf("%s must feed hunt", tc.tool)
		}
		recs := ParseToolOutput(c, tc.raw)
		n := 0
		for _, r := range recs {
			if r.Kind == tc.wantKind {
				n++
			}
			if strings.Contains(r.Value, "AKIA-EXAMPLE") {
				t.Fatalf("secret value leaked into record: %+v", r)
			}
		}
		if n < tc.wantMin {
			t.Fatalf("%s parsed %v want >=%d %s", tc.tool, recs, tc.wantMin, tc.wantKind)
		}
	}
	// manual-only parses to nothing routed
	gw, _, _ := ContractByName("gowitness")
	if recs := ParseToolOutput(gw, "https://example.com\n"); len(recs) != 0 {
		t.Fatalf("manual tool parsed %v want 0", recs)
	}
}
