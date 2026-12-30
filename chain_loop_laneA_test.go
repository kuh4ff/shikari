package main

// Lane A lab proof: candidate -> hop loop over the real chain engine.
// Lab hosts only (example.com), no requests are sent by the loop.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/twin"
)

func chainLabInventory(host string) discovery.Inventory {
	return discovery.Inventory{Target: host, Endpoints: []discovery.Endpoint{
		{Subdomain: host, Method: "GET", Path: "/fetch", URL: "https://" + host + "/fetch", Params: []string{"url"}},
		{Subdomain: host, Method: "GET", Path: "/api/users/123", URL: "https://" + host + "/api/users/123", Params: []string{"id"}, Kind: "api"},
		{Subdomain: host, Method: "POST", Path: "/reset", URL: "https://" + host + "/reset"},
	}}
}

func writeChainLabAssets(t *testing.T, dir, host string) {
	t.Helper()
	assets := discovery.AssetStore{Target: host, Hosts: []discovery.HostAsset{
		{Name: host, Live: true, InScope: true, Tech: []string{"aws", "cloudflare"}},
	}}
	data, err := json.Marshal(assets)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func hopState(rep chainLoopReport, host, chainID, stepID string) string {
	for _, hr := range rep.Hosts {
		if hr.Host != host {
			continue
		}
		for _, res := range hr.Results {
			if res.ChainID == chainID {
				return res.HopStates[stepID]
			}
		}
	}
	return ""
}

// Hunt phase: an SSRF candidate evidences the confirm-ssrf hop on both
// SSRF chains, grants the bound internal-net position, and queues the
// metadata + internal-fingerprint next hops. Impact stays 0 because
// evidenced != confirmed.
func TestChainLoopHuntCandidateEvidencesHopAndQueuesNext(t *testing.T) {
	dir := t.TempDir()
	writeChainLabAssets(t, dir, "a.example.com")
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "hunt",
		Candidates: []core.Candidate{
			{ID: "EV-1", Module: "h07_ssrf", Title: "SSRF candidate", URL: "https://a.example.com/fetch?url=https://example.org"},
		},
		Inventory: chainLabInventory("a.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DistinctCandidates != 1 || rep.MappedCandidates != 1 || rep.UnmappedCandidates != 0 {
		t.Fatalf("candidate counts %+v", rep)
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "confirm-ssrf"); got != "evidenced" {
		t.Fatalf("confirm-ssrf state %q want evidenced", got)
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "metadata-shape"); got != "hypothesised" {
		t.Fatalf("metadata-shape state %q want hypothesised (queued next hop)", got)
	}
	if rep.DistinctHopsEvidenced != 2 {
		t.Fatalf("evidenced hops %d want 2 distinct (ssrf-cloud + ssrf-internal confirm-ssrf)", rep.DistinctHopsEvidenced)
	}
	if rep.DistinctNextHopsQueued != 2 {
		t.Fatalf("next hops queued %d want 2 (metadata-shape, internal-fingerprint)", rep.DistinctNextHopsQueued)
	}
	if rep.ImpactClaimed != 0 {
		t.Fatalf("hunt phase claimed impact %d, want 0 (candidate is not a finding)", rep.ImpactClaimed)
	}
	if _, err := os.Stat(filepath.Join(dir, "chains.json")); err != nil {
		t.Fatalf("chains.json not persisted: %v", err)
	}
	t.Log(chainLoopSummaryLine(rep))
}

// Cross-host: host A's SSRF position must not unlock host B's metadata
// hop, and B's metadata candidate alone claims nothing.
func TestChainLoopCrossHostPositionDoesNotUnlock(t *testing.T) {
	dir := t.TempDir()
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "hunt",
		Candidates: []core.Candidate{
			{ID: "EV-A", Module: "h07_ssrf", Title: "SSRF candidate", URL: "https://a.example.com/fetch?url=x"},
			{ID: "EV-B", Module: "h07_ssrf", Title: "Cloud metadata endpoint reachable", URL: "https://b.example.com/fetch?url=x"},
		},
		Inventory: chainLabInventory("a.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := hopState(rep, "b.example.com", "chain.ssrf-cloud", "metadata-shape"); got != "blocked" {
		t.Fatalf("host B metadata hop %q want blocked (host A token must not unlock B)", got)
	}
	if rep.ImpactClaimed != 0 {
		t.Fatalf("cross-host impact claimed %d want 0", rep.ImpactClaimed)
	}
}

// Validate phase: confirmed findings confirm hops; a fully confirmed
// same-host chain claims impact exactly once.
func TestChainLoopValidateConfirmedFindingsClaimImpactOnce(t *testing.T) {
	dir := t.TempDir()
	writeChainLabAssets(t, dir, "a.example.com")
	cands := []core.Candidate{
		{ID: "EV-1", Module: "h07_ssrf", Title: "SSRF", URL: "https://a.example.com/fetch?url=x"},
		{ID: "EV-2", Module: "h07_ssrf", Title: "Cloud metadata endpoint reachable", URL: "https://a.example.com/fetch?url=y"},
	}
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "validate",
		Candidates: cands, Findings: cands,
		Inventory: chainLabInventory("a.example.com"), Sessions: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ImpactClaimed != 1 {
		t.Fatalf("impact claimed %d want exactly 1 (chain.ssrf-cloud)", rep.ImpactClaimed)
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "metadata-shape"); got != "confirmed" {
		t.Fatalf("metadata hop %q want confirmed", got)
	}
	// xxe-ssrf shares the metadata hop evidence but its XXE hop was
	// never confirmed, so it must not claim.
	if got := hopState(rep, "a.example.com", "chain.xxe-ssrf", "confirm-xxe"); got == "confirmed" {
		t.Fatalf("confirm-xxe confirmed without XXE evidence")
	}
}

// Labelled, rejected and unmapped candidates evidence nothing and are
// counted distinctly, never guessed into a hop.
func TestChainLoopLabelledRejectedUnmappedEvidenceNothing(t *testing.T) {
	dir := t.TempDir()
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "validate",
		Candidates: []core.Candidate{
			{ID: "EV-L", Module: "h16_payload", Title: "Reflected XSS (candidate)", URL: "https://a.example.com/?q=x", Proof: "reflection is not exploitation"},
			{ID: "EV-R", Module: "h07_ssrf", Title: "SSRF candidate", URL: "https://a.example.com/fetch?url=x"},
			{ID: "EV-U", Module: "tools_nikto", Title: "Server header disclosure", URL: "https://a.example.com/"},
		},
		ExcludedIDs: []string{"EV-R"},
		Inventory:   chainLabInventory("a.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DistinctCandidates != 3 || rep.LabelledDemoted != 1 || rep.UnmappedCandidates != 1 || rep.MappedCandidates != 0 {
		t.Fatalf("counts distinct=%d labelled=%d unmapped=%d mapped=%d",
			rep.DistinctCandidates, rep.LabelledDemoted, rep.UnmappedCandidates, rep.MappedCandidates)
	}
	if rep.DistinctHopsEvidenced != 0 || rep.DistinctHopsConfirmed != 0 || rep.ImpactClaimed != 0 {
		t.Fatalf("demoted/rejected/unmapped evidenced a hop: %+v", rep)
	}
}

// IDOR candidate with a session pair evidences the IDOR read hops and
// queues the mass-assignment / reset next hops, impact still 0.
func TestChainLoopIDORCandidateQueuesAuthzNextHops(t *testing.T) {
	dir := t.TempDir()
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "hunt",
		Candidates: []core.Candidate{
			{ID: "EV-I", Module: "a01_access", Title: "IDOR candidate", URL: "https://a.example.com/api/users/123"},
		},
		Inventory: chainLabInventory("a.example.com"), Sessions: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := hopState(rep, "a.example.com", "chain.idor-authz", "idor-read"); got != "evidenced" {
		t.Fatalf("idor-read %q want evidenced", got)
	}
	if rep.DistinctNextHopsQueued < 1 {
		t.Fatalf("no next hop queued after IDOR candidate: %+v", rep.Hosts)
	}
	if rep.ImpactClaimed != 0 {
		t.Fatalf("impact claimed %d want 0 in hunt phase", rep.ImpactClaimed)
	}
}

// Production wiring guard: cmdHunt and cmdValidate must both call the
// loop. This is the caller that did not exist before lane A.
// NEXT135: cmdHunt generation wrapper se jaata hai
// (runChainGenerationHunt -> runChainLoop), cmdValidate
// best-effort se -- dono caller named, pin sach par.
func TestChainLoopProductionCallersWired(t *testing.T) {
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "runChainGenerationHunt("); n < 1 {
		t.Fatalf("main.go runChainGenerationHunt callers %d want >=1 (cmdHunt)", n)
	}
	if n := strings.Count(string(data), "runChainLoopBestEffort("); n < 1 {
		t.Fatalf("main.go runChainLoopBestEffort callers %d want >=1 (cmdValidate)", n)
	}
	gen, err := os.ReadFile("chain_generation_next135.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gen), "runChainLoop(chainLoopInput") {
		t.Fatal("generation wrapper runChainLoop nahi chalata")
	}
}

// Production lab: cmdHunt itself (not just runChainLoop) writes
// chains.json with phase=hunt and claims no impact.
func TestChainLoopProductionHuntLab(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
	if err := os.WriteFile(filepath.Join("config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[{"subdomain":"127.0.0.1","method":"GET","path":"/fetch","url":"` + srv.URL + `/fetch","params":["url"],"auth_required":false,"source":"lab","protocol":"rest"}]}`
	if err := os.WriteFile("inventory.json", []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe"}); err != nil {
		t.Fatalf("cmdHunt lab: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "chains.json"))
	if err != nil {
		t.Fatalf("production hunt did not write chains.json: %v", err)
	}
	var rep chainLoopReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Phase != "hunt" || rep.ImpactClaimed != 0 {
		t.Fatalf("hunt chains.json phase=%q impact=%d want hunt/0", rep.Phase, rep.ImpactClaimed)
	}
	t.Log(chainLoopSummaryLine(rep))
}

// Production lab: cmdValidate confirming a twin BOLA replay confirms
// the IDOR hop in chains.json and queues the next authz hop, with no
// impact claim (mass-assignment hop was never confirmed).
func TestChainLoopProductionValidateLab(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		`[{"id":"EV-A01-R001","module":"a01_access","title":"Cross-account replay: session B receives session A's object (candidate)","url":"`+srv.URL+`/api/deal/123","severity":"Medium","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"GET `+srv.URL+`/api/deal/123 with session test-a -> 200; same URL with session test-b -> 200 with identical body; random-id and bumped-id controls pass."}]`)
	inv := `{"target":"127.0.0.1","endpoints":[` +
		`{"subdomain":"127.0.0.1","method":"GET","path":"/api/user/me","url":"` + srv.URL + `/api/user/me","protocol":"rest","source":"twin"},` +
		`{"subdomain":"127.0.0.1","method":"GET","path":"/api/deal/123","url":"` + srv.URL + `/api/deal/123","protocol":"rest","source":"twin"}]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	sess := `[{"role":"test-a","target":"127.0.0.1","cookie":"twin-session=twin-a"},{"role":"test-b","target":"127.0.0.1","cookie":"twin-session=twin-b"}]`
	if err := os.WriteFile(filepath.Join(dir, "config", "sessions.json"), []byte(sess), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate lab: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "chains.json"))
	if err != nil {
		t.Fatalf("production validate did not write chains.json: %v", err)
	}
	var rep chainLoopReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Phase != "validate" {
		t.Fatalf("chains.json phase %q want validate", rep.Phase)
	}
	if got := hopState(rep, "127.0.0.1", "chain.idor-authz", "idor-read"); got != "confirmed" {
		t.Fatalf("idor-read hop %q want confirmed after validate (rep %+v)", got, rep)
	}
	if rep.DistinctNextHopsQueued < 1 {
		t.Fatalf("validate queued no next hop: %+v", rep.Hosts)
	}
	if rep.ImpactClaimed != 0 {
		t.Fatalf("impact claimed %d want 0 (only first hop confirmed)", rep.ImpactClaimed)
	}
	t.Log(chainLoopSummaryLine(rep))
}
