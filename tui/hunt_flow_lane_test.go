package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/events"
)

func writeHuntFlowFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	evs := []events.Event{
		{Type: events.TypePhase, Step: "discover", Verdict: "running"},
		{Type: events.TypeToolStart, Step: "discover", Item: "subfinder"},
		{Type: events.TypeToolDone, Step: "discover", Item: "subfinder", Exit: intPtr(0)},
		{Type: events.TypeToolStart, Step: "discover", Item: "katana"},
		{Type: events.TypeRequestSent, Step: "discover", Method: "GET", URL: "https://example.test/", Status: 200},
		{Type: events.TypeHunterStart, Step: "hunt", Item: "H07"},
		{Type: events.TypeHunterDone, Step: "hunt", Item: "H07", Verdict: "done", Detail: "2 new candidate(s) Bearer abcdefghijklmnop"},
		{Type: events.TypeHunterDone, Step: "hunt", Item: "H01", Verdict: "skipped", Detail: "no sessions"},
		{Type: events.TypePayloadSent, Step: "hunt", Generator: "ssrf", Param: "url"},
		{Type: events.TypeValidateVerdict, Step: "validate", Item: "EV-1", Verdict: "confirmed"},
		{Type: events.TypeValidateVerdict, Step: "validate", Item: "EV-2", Verdict: "rejected"},
	}
	var b strings.Builder
	for i, ev := range evs {
		ev.Ts = time.Date(2026, 12, 17, 2, 0, i, 0, time.UTC)
		data, _ := json.Marshal(ev)
		b.Write(data)
		b.WriteByte('\n')
	}
	b.WriteString("{not json\n")
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"funnel.json": `{"target":"example.test","funnels":{
			"katana":{"in":10,"parsed":10,"deduped":8,"in_scope":8,"routed":8,"hunted":3,"orphaned":0},
			"gowitness":{"in":4,"parsed":4,"deduped":4,"in_scope":4,"routed":0,"hunted":0,"orphaned":4}}}`,
		"coverage.json": `{"endpoints_found":5,"endpoints_total":7,"static_assets":2,"endpoints_tested":0,"params_found":3,"forms_found":1,"roles_measured":1,"tools_run":4,"tools_missing":2}`,
		"graph.json":    `{"nodes":[{"id":"a","kind":"subdomain","label":"example.test"},{"id":"b","kind":"endpoint","label":"GET /"}],"edges":[{"from":"a","to":"b","kind":"serves"}]}`,
		"inventory.json": `{"target":"example.test","endpoints":[
			{"subdomain":"example.test","method":"GET","path":"/api/fetch","url":"https://example.test/api/fetch?url=x","params":["url"],"kind":"api"},
			{"subdomain":"example.test","method":"GET","path":"/users/42","url":"https://example.test/users/42","params":["id"],"kind":"route"},
			{"subdomain":"example.test","method":"POST","path":"/upload","url":"https://example.test/upload","params":[],"kind":"route"}]}`,
		"candidates.json": `[
			{"id":"EV-1","module":"ssrf-deep","title":"SSRF candidate","url":"https://example.test/api/fetch?url=x"},
			{"id":"EV-1","module":"ssrf-deep","title":"SSRF candidate","url":"https://example.test/api/fetch?url=x"},
			{"id":"EV-2","module":"xss-deep","title":"Reflected XSS (candidate)","url":"https://example.test/?q=x"}]`,
		"findings.json": `[{"id":"EV-9","module":"idor","title":"IDOR confirmed","url":"https://example.test/users/42"}]`,
		"rejected.json": `[{"id":"EV-2","reason":"not exploitable"}]`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func intPtr(n int) *int { return &n }

func TestHuntFlowProjectionLive(t *testing.T) {
	dir := writeHuntFlowFixture(t)
	p := LoadHuntFlow(dir, 0)
	if !p.EventsPresent || p.EventCount != 11 || p.Malformed != 1 {
		t.Fatalf("events present=%v count=%d malformed=%d", p.EventsPresent, p.EventCount, p.Malformed)
	}
	if p.ReconToolsDone != 1 || p.CrawlToolsDone != 0 ||
		len(p.CrawlToolsRunning) != 1 || p.CrawlToolsRunning[0] != "katana" {
		t.Fatalf("recon/crawl split reconDone=%d crawlDone=%d crawlRunning=%v",
			p.ReconToolsDone, p.CrawlToolsDone, p.CrawlToolsRunning)
	}
	byKey := map[string]HuntPhaseLive{}
	for _, ph := range p.Phases {
		byKey[ph.Key] = ph
	}
	if byKey["discover"].Status != "running" {
		t.Fatalf("discover status %q want running (katana still running)", byKey["discover"].Status)
	}
	hunt := byKey["hunt"]
	if hunt.HuntersDone != 1 || hunt.HuntersSkipped != 1 || hunt.Payloads != 1 {
		t.Fatalf("hunt done=%d skipped=%d payloads=%d", hunt.HuntersDone, hunt.HuntersSkipped, hunt.Payloads)
	}
	val := byKey["validate"]
	if val.VerdictConfirmed != 1 || val.VerdictRejected != 1 {
		t.Fatalf("validate verdicts %d/%d", val.VerdictConfirmed, val.VerdictRejected)
	}
	// Distinct counts: duplicate EV-1 candidate row counts once.
	if p.CandidatesDistinct != 2 || p.ConfirmedDistinct != 1 || p.RejectedDistinct != 1 {
		t.Fatalf("distinct cand=%d conf=%d rej=%d", p.CandidatesDistinct, p.ConfirmedDistinct, p.RejectedDistinct)
	}
	joined := strings.Join(p.LiveLines(), "\n")
	for _, want := range []string{"recon", "crawl", "hunt", "validate", "candidates are not findings"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("live lines missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "abcdefghijklmnop") {
		t.Fatalf("secret leaked into live lines:\n%s", joined)
	}
}

func TestHuntFlowFunnelCoverageChain(t *testing.T) {
	dir := writeHuntFlowFixture(t)
	p := LoadHuntFlow(dir, 0)
	if !p.FunnelPresent || p.FunnelTools != 2 || p.DeadEnds != 1 {
		t.Fatalf("funnel present=%v tools=%d deadEnds=%d", p.FunnelPresent, p.FunnelTools, p.DeadEnds)
	}
	funnel := strings.Join(p.FunnelDisplayLines(), "\n")
	if !strings.Contains(funnel, "DEGRADED") || !strings.Contains(funnel, "dead-end") {
		t.Fatalf("funnel lines not honest:\n%s", funnel)
	}
	cov := strings.Join(p.CoverageLines(), "\n")
	if !strings.Contains(cov, "do not read as tested") {
		t.Fatalf("coverage tested=0 must be DEGRADED-labelled:\n%s", cov)
	}
	// Next-wave A: the stage ledger replaces the old
	// "matrix not shown" line -- absent stages are named gaps.
	if !strings.Contains(cov, "coverage[recon]: not-tested") || !strings.Contains(cov, "no coverage records for stage") {
		t.Fatalf("coverage must name stage-ledger gaps:\n%s", cov)
	}
	// Chain predicates evidenced from inventory/candidates only.
	for _, pred := range []string{"inventory", "endpoint:api",
		"endpoint:url-like-param", "endpoint:object-id",
		"endpoint:upload", "candidate:ssrf", "candidate:xss",
		"candidate:idor"} {
		if p.Predicates[pred] == 0 {
			t.Fatalf("predicate %s not evidenced: %v", pred, p.Predicates)
		}
	}
	if p.Predicates["candidate:ssrf"] != 1 {
		t.Fatalf("candidate:ssrf distinct=%d want 1 (dedup)", p.Predicates["candidate:ssrf"])
	}
	chain := strings.Join(p.ChainDisplayLines(), "\n")
	if !strings.Contains(chain, "hypotheses") || !strings.Contains(chain, "session:pair chains blocked") {
		t.Fatalf("chain lines not honest:\n%s", chain)
	}
	if p.ChainReady+p.ChainBlocked != 22 {
		t.Fatalf("chains ready+blocked=%d want 22 distinct", p.ChainReady+p.ChainBlocked)
	}
	// With a session pair, fewer chains block (session predicate).
	p2 := LoadHuntFlow(dir, 2)
	if p2.ChainBlocked >= p.ChainBlocked {
		t.Fatalf("session pair should unblock chains: %d -> %d", p.ChainBlocked, p2.ChainBlocked)
	}
	if !p.GraphPresent || p.GraphNodes != 2 || p.GraphEdges != 1 {
		t.Fatalf("graph present=%v nodes=%d edges=%d", p.GraphPresent, p.GraphNodes, p.GraphEdges)
	}
}

func TestHuntFlowEmptyDirBlocked(t *testing.T) {
	p := LoadHuntFlow(t.TempDir(), 0)
	for name, lines := range map[string][]string{
		"live": p.LiveLines(), "funnel": p.FunnelDisplayLines(),
		"coverage": p.CoverageLines(),
	} {
		joined := strings.Join(lines, "\n")
		if !strings.Contains(joined, "BLOCKED") {
			t.Fatalf("%s empty dir must render BLOCKED:\n%s", name, joined)
		}
	}
	in := BuildGraphFlowInput("", 0)
	if len(in.LiveLines) != 0 || in.Nodes != 0 {
		t.Fatalf("empty dir input must be zero: %+v", in)
	}
	// Graphs screen tabs render BLOCKED, never invented counts.
	for tab := 0; tab < 5; tab++ {
		st := GraphsFlowsState(GraphFlowInput{}, tab)
		joined := strings.Join(st.Rows, "\n")
		if tab < 4 && !strings.Contains(joined, "BLOCKED") &&
			!strings.Contains(joined, "DEGRADED") {
			t.Fatalf("tab %d empty input must be honest:\n%s", tab, joined)
		}
	}
}

func TestHuntFlowGraphsTabsWired(t *testing.T) {
	dir := writeHuntFlowFixture(t)
	in := BuildGraphFlowInput(dir, 0)
	if in.Nodes != 2 || len(in.LiveLines) == 0 || len(in.FunnelLines) == 0 ||
		len(in.CoverageLines) == 0 || len(in.ChainLines) == 0 {
		t.Fatalf("graph input not wired: %+v", in)
	}
	wants := map[int]string{0: "chain", 1: "recon", 2: "funnel", 3: "coverage", 4: "registry accounting", 5: ":"}
	for tab, want := range wants {
		st := GraphsFlowsState(in, tab)
		if st.ActiveTab != tab || len(st.Tabs) != 6 {
			t.Fatalf("tab %d active=%d tabs=%v", tab, st.ActiveTab, st.Tabs)
		}
		if !strings.Contains(strings.Join(st.Rows, "\n"), want) {
			t.Fatalf("tab %d missing %q:\n%s", tab, want, strings.Join(st.Rows, "\n"))
		}
	}
	m := NewLane2Model(Lane2Data{Graph: in}).gotoScreen("graphs")
	for i := 0; i < 6; i++ {
		m = m.Dispatch("graphs.tab")
	}
	if m.GraphTab != 0 {
		t.Fatalf("tab cycle 6x should wrap to 0, got %d", m.GraphTab)
	}
	m = m.Dispatch("tab:3")
	if m.GraphTab != 3 {
		t.Fatalf("tab:3 click dispatch got %d", m.GraphTab)
	}
}
