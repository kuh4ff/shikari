package tui

import (
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Next-wave A: TUI reads the canonical discovery/assets.json +
// discovery/funnel.json and folds the all-stage coverage ledger;
// absent stages render as named gaps, not invented matrix cells.
func TestHuntFlowLedgerAndAssetTruth(t *testing.T) {
	dir := t.TempDir()
	st := discovery.NewAssetStore("example.com")
	st.AddHost(discovery.HostAsset{Name: "api.example.com", Live: true, Sources: []string{"subfinder"}})
	st.AddEndpoint(discovery.Endpoint{Subdomain: "api.example.com", Method: "GET", Path: "/search",
		URL: "https://api.example.com/search?q=1", Params: []string{"q"}, Source: "katana"})
	st.AddFunnel("katana", discovery.Funnel{In: 4, Parsed: 4, Deduped: 4, InScope: 4, Routed: 4})
	st.RouteAll(&core.Scope{Target: "example.com", InScope: []string{"*.example.com"}})
	if err := st.Write(filepath.Join(dir, "discovery")); err != nil {
		t.Fatal(err)
	}
	core.StopCapture()
	if _, err := core.AppendCoverageRecords(dir, []core.CoverageRecord{
		{Stage: "recon", Host: "example.com", Family: "recon-tools", Hunter: "subfinder", Outcome: "ran", HuntersTotal: 1},
		{Stage: "hunt", Host: "example.com", Family: "bugclasses", Hunter: "xss", Outcome: "blocked", Reason: "session-missing", HuntersTotal: 1},
	}); err != nil {
		t.Fatal(err)
	}
	p := LoadHuntFlow(dir, 0)
	if !p.FunnelPresent || p.FunnelTools != 1 {
		t.Fatalf("canonical discovery/funnel.json not read: present=%v tools=%d src=%s", p.FunnelPresent, p.FunnelTools, p.FunnelSource)
	}
	cov := strings.Join(p.CoverageLines(), "\n")
	for _, want := range []string{
		"coverage[recon]: tested",
		"coverage[crawl]: not-tested",
		"coverage[validate]: not-tested",
		"coverage[report]: not-tested",
		"session-missing",
		"assets: 1 distinct host(s)",
	} {
		if !strings.Contains(cov, want) {
			t.Fatalf("coverage lines missing %q:\n%s", want, cov)
		}
	}
	if strings.Contains(cov, "host-level coverage: events carry no per-host") {
		t.Fatalf("stale no-attribution line must be gone:\n%s", cov)
	}
	// Empty run dir: gaps named, nothing tested.
	empty := LoadHuntFlow(t.TempDir(), 0)
	ecov := strings.Join(empty.CoverageLines(), "\n")
	if !strings.Contains(ecov, "coverage[recon]: not-tested") || !strings.Contains(ecov, "asset store gap:") {
		t.Fatalf("empty dir must name gaps:\n%s", ecov)
	}
}
