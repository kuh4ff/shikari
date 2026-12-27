package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"shikari/core"
)

func writeSummaryJSON(t *testing.T, dir, name string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// Plan/82c: LoadSummary must count endpoints the way the report
// does — static assets excluded (plan/50) — and must keep demoting
// a STALE labelled row (plan/81 safety net) while counting fresh
// unlabelled findings as confirmed.
func TestLoadSummaryCounts(t *testing.T) {
	dir := t.TempDir()
	type summaryTestEndpoint struct {
		Path string `json:"path"`
		URL  string `json:"url"`
	}
	eps := []summaryTestEndpoint{}
	for i := 1; i <= 20; i++ {
		p := fmt.Sprintf("/api/route-%02d", i)
		eps = append(eps, summaryTestEndpoint{Path: p, URL: "http://127.0.0.1:12777" + p})
	}
	for i := 1; i <= 10; i++ {
		p := fmt.Sprintf("/page-%02d", i)
		eps = append(eps, summaryTestEndpoint{Path: p, URL: "http://127.0.0.1:12777" + p})
	}
	for _, s := range []string{"/static/app.js", "/static/app.css", "/static/logo.png"} {
		eps = append(eps, summaryTestEndpoint{Path: s, URL: "http://127.0.0.1:12777" + s})
	}
	writeSummaryJSON(t, dir, "inventory.json", map[string]any{"target": "127.0.0.1", "endpoints": eps})
	cands := []core.Candidate{
		{ID: "EV-A01-R001", Module: "a01_access", Title: "BOLA one", URL: "http://127.0.0.1:12777/api/route-01", Severity: "High"},
		{ID: "EV-BC01-001", Module: "bc01", Title: "BC one", URL: "http://127.0.0.1:12777/api/route-02", Severity: "Low"},
		{ID: "EV-H16-001", Module: "h16_payload", Title: "Reflected input (candidate)", URL: "http://127.0.0.1:12777/api/route-03", Severity: "Medium"},
	}
	writeSummaryJSON(t, dir, "candidates.json", cands)
	findings := []core.Candidate{
		{ID: "EV-A01-R001", Module: "a01_access", Title: "BOLA one", URL: "http://127.0.0.1:12777/api/route-01", Severity: "High"},
		{ID: "EV-BC01-001", Module: "bc01", Title: "BC one", URL: "http://127.0.0.1:12777/api/route-02", Severity: "Low"},
		// Stale labelled row: its ID is NOT in candidates.json, so
		// the demotion appends it back to CandidatesArr (3+1).
		// (Same ID as a candidate would already be there — the
		// append is deduped by ID.)
		{ID: "EV-H16-999", Module: "h16_payload", Title: "Reflected input (candidate)", URL: "http://127.0.0.1:12777/api/route-03", Severity: "Medium"},
	}
	writeSummaryJSON(t, dir, "findings.json", findings)
	writeSummaryJSON(t, dir, "rejected.json", []map[string]string{{"id": "EV-H16-002", "reason": "labelled candidate"}})
	sum := LoadSummary(dir)
	if sum.Endpoints != 30 {
		t.Fatalf("want 30 non-static endpoints (33 rows incl. 3 static), got %d", sum.Endpoints)
	}
	if sum.Confirmed != 2 {
		t.Fatalf("want 2 confirmed (stale labelled row demoted), got %d", sum.Confirmed)
	}
	// NEXT27-FE distinct partitions: universe 3 + 1 demoted
	// = 4 Candidates, minus 2 confirmed = 2 unconfirmed.
	if sum.Candidates != 4 || sum.CandidatesUnconfirmed != 2 {
		t.Fatalf("want universe 4 / unconfirmed 2, got %d/%d", sum.Candidates, sum.CandidatesUnconfirmed)
	}
	if len(sum.CandidatesArr) != 4 {
		t.Fatalf("want demoted row back in CandidatesArr (3+1), got %d", len(sum.CandidatesArr))
	}
	if sum.Rejected != 1 {
		t.Fatalf("want 1 rejected, got %d", sum.Rejected)
	}
}
