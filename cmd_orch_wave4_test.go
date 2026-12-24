package main

import (
	"testing"

	"shikari/core"
)

// Wave4 orchestration: candidate fingerprint dedup must collapse
// the same bug re-minted with different payload values in the
// URL query, and must NOT collapse different bug classes
// (CWE) on the same endpoint+param.
func TestWave4DedupFingerprintNormalisesQueryValues(t *testing.T) {
	in := []core.Candidate{
		{ID: "A1", Module: "tools_dalfox", URL: "https://t.test/search?q=<script>1", CWE: "CWE-79", Proof: "param=q"},
		{ID: "A2", Module: "tools_dalfox", URL: "https://t.test/search?q=<script>2", CWE: "CWE-79", Proof: "param=q"},
		{ID: "A3", Module: "tools_dalfox", URL: "https://t.test/search?q=x&lang=en", CWE: "CWE-79", Proof: "param=q"},
		{ID: "B1", Module: "tools_dalfox", URL: "https://t.test/search?q=x", CWE: "CWE-89", Proof: "param=q"},
		{ID: "C1", Module: "h07_ssrf", URL: "https://t.test/fetch?url=a", CWE: "CWE-918", Proof: "param=url"},
		{ID: "C2", Module: "h07_ssrf", URL: "https://t.test/fetch?url=b", CWE: "CWE-918", Proof: "param=url"},
	}
	out, collapsed := dedupCandidates(in)
	if len(out) != 3 || collapsed != 3 {
		t.Fatalf("distinct=%d collapsed=%d, want 3/3 (dalfox q XSS once, CWE-89 separate, SSRF once)", len(out), collapsed)
	}
}

func TestWave4InventoryTargetHostPortMatchesScopeHost(t *testing.T) {
	if !inventoryTargetMatches("127.0.0.1:18931", "127.0.0.1") {
		t.Fatal("host:port inventory target must match scope host (discover->hunt lab arrow)")
	}
	if !inventoryTargetMatches("https://Example.COM:8443/", "example.com") {
		t.Fatal("scheme+port+case must normalise")
	}
	if inventoryTargetMatches("hpanel.hostinger.com", "hostinger.com") {
		t.Fatal("subdomain inventory must still refuse (P0 stale-inventory guard)")
	}
	if inventoryTargetMatches("evil.test", "example.com") {
		t.Fatal("different host must refuse")
	}
}

func TestWave4NestedHelpUnknownSubcommand(t *testing.T) {
	for _, tc := range [][2]string{
		{"proxy", "replay"}, {"plan", "show"}, {"env", "status"}, {"auth", "probe"},
	} {
		if !nestedHelpRequested(tc[0], []string{tc[1], "--help"}) {
			t.Fatalf("%s %s --help must print group help, execute nothing", tc[0], tc[1])
		}
	}
	if nestedHelpRequested("tools", []string{"verify", "--name", "--help"}) {
		t.Fatal("--help as a flag value must keep its meaning")
	}
	if nestedHelpRequested("hunt", []string{"--target", "--help"}) {
		t.Fatal("hunt --target --help keeps its meaning (value position)")
	}
}
