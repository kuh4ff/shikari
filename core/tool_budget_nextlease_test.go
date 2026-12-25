package core

import "testing"

// Next-lease lane: graphw00f detect-only few-shot accept +
// refuse shapes. Census-stdin fiction must not create the
// host: derivation follows argv only.
func TestNextLeaseGraphw00f(t *testing.T) {
	accept := []string{"graphw00f", "-d", "-t", "https://lab.example.test/api/items?id=1"}
	hosts, rate, ok := BudgetFromArgv(accept, "")
	if !ok || rate != 1 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
		t.Fatalf("detect-only: hosts=%v rate=%d ok=%v, want [lab.example.test] 1 true", hosts, rate, ok)
	}
	refuse := map[string][]string{
		"fingerprint mode":      {"graphw00f", "-d", "-f", "-t", "https://lab.example.test/"},
		"custom wordlist":       {"graphw00f", "-d", "-w", "paths.txt", "-t", "https://lab.example.test/"},
		"no detect":             {"graphw00f", "-t", "https://lab.example.test/"},
		"two targets":           {"graphw00f", "-d", "-t", "https://a.example.test/", "-t", "https://b.example.test/"},
		"second url token":      {"graphw00f", "-d", "-t", "https://lab.example.test/", "https://other.example.test/"},
		"no url":                {"graphw00f", "-d", "-t", "lab.example.test"},
		"other tool same shape": {"clairvoyance", "-d", "-t", "https://lab.example.test/"},
	}
	for name, argv := range refuse {
		if _, _, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("%s: derived a lease, want named lease-uncovered: %v", name, argv)
		}
	}
	// File-input list scanner + census stdin fiction: no host
	// may be invented from stdin for a shape with no proven
	// bound (subjack -w list, concurrency only).
	if _, _, ok := BudgetFromArgv(
		[]string{"subjack", "-w", "staged/input.txt", "-ssl", "-t", "2", "-timeout", "10"},
		"lab.example.test\n"); ok {
		t.Errorf("subjack list shape derived lease from census stdin fiction")
	}
	// titus --validate / trufflehog verify: third-party API
	// hosts underivable, workers/concurrency is not a rate.
	for name, argv := range map[string][]string{
		"titus validate":    {"titus", "scan", "staged/input.txt", "--format", "json", "--validate", "--validate-workers", "1"},
		"trufflehog verify": {"trufflehog", "filesystem", "--json", "--no-update", "--concurrency=1", "staged/input.txt"},
		"jwt playbook":      {"jwt_tool", "-r", "staged/input.txt", "-M", "pb"},
	} {
		if _, _, ok := BudgetFromArgv(argv, "lab.example.test\n"); ok {
			t.Errorf("%s: derived a lease, want named lease-uncovered: %v", name, argv)
		}
	}
	// xnlinkfinder crawl argv: real -rl rate + real URL host.
	hosts, rate, ok = BudgetFromArgv([]string{
		"xnLinkFinder", "-i", "https://lab.example.test", "-d", "1",
		"-rl", "2", "-p", "1", "-sf", "lab.example.test",
		"-o", "staged/out.json", "-ow"}, "")
	if !ok || rate != 2 || len(hosts) != 1 || hosts[0] != "lab.example.test" {
		t.Fatalf("xnlinkfinder crawl: hosts=%v rate=%d ok=%v, want [lab.example.test] 2 true", hosts, rate, ok)
	}
}
