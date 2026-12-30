package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/oast"
	"shikari/discovery"
)

// NEXT145 A1 production-shape: asal generateDefaultHypotheses
// path se P16-P20 hypothesis banti hai approve/session/
// OAST/ceiling wajah ke saath, journal reconcile gin-ti
// ke saath. Synthetic hypothesis par hara test wired
// saboot nahi hai -- ye asal generation path hai.
func TestNext145PatternHypothesisProductionShape(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/fetch-redirect", URL: "http://127.0.0.1/api/fetch-redirect", Params: []string{"url"}},
		{Method: "POST", Path: "/api/profile/merge", URL: "http://127.0.0.1/api/profile/merge", JSONFields: []string{"settings"}},
		{Method: "POST", Path: "/api/xml/import", URL: "http://127.0.0.1/api/xml/import"},
		{Method: "POST", Path: "/profile", URL: "http://127.0.0.1/profile",
			Forms: []discovery.Form{{Inputs: []string{"display_name"}}}},
		{Method: "POST", Path: "/coupon/redeem", URL: "http://127.0.0.1/coupon/redeem",
			Params: []string{"coupon_code"}},
		{Method: "GET", Path: "/about", URL: "http://127.0.0.1/about", Params: []string{"page"}},
	}}
	hyps := generateDefaultHypotheses(inv)
	byPattern := map[string]int{}
	for _, h := range hyps {
		if h.PatternID == "" {
			continue
		}
		byPattern[h.PatternID]++
		if strings.Contains(h.Endpoint, "/about") {
			t.Errorf("saaf surface par pattern hypothesis: %s", h.PatternID)
		}
		switch h.PatternID {
		case "pat.ssrf-redirect-to-marker":
			if !strings.Contains(h.Claim, "approve: payloads") ||
				!strings.Contains(h.Claim, "oast: true") ||
				!strings.Contains(h.Falsification, "late-hit still-open") ||
				!strings.Contains(h.Falsification, "oast-hit") {
				t.Errorf("P16 claim/falsification incomplete: %s | %s", h.Claim, h.Falsification)
			}
		case "pat.proto-pollution-json-merge":
			if !strings.Contains(h.Claim, "approve: payloads+write") ||
				!strings.Contains(h.Claim, "session: one") ||
				!strings.Contains(h.Claim, "merge-semantics-unproven-offline") ||
				!strings.Contains(h.Falsification, "sequence") {
				t.Errorf("P17 claim/falsification incomplete: %s | %s", h.Claim, h.Falsification)
			}
		case "pat.xxe-external-entity-marker":
			if !strings.Contains(h.Claim, "approve: payloads") ||
				!strings.Contains(h.Claim, "approve union") ||
				!strings.Contains(h.Falsification, "body") {
				t.Errorf("P18 claim/falsification incomplete: %s | %s", h.Claim, h.Falsification)
			}
		case "pat.stored-xss-profile-field":
			if !strings.Contains(h.Claim, "approve: write") ||
				!strings.Contains(h.Claim, "render-context-unproven-offline") {
				t.Errorf("P19 claim incomplete: %s", h.Claim)
			}
		case "pat.race-coupon-double-redeem":
			if !strings.Contains(h.Claim, "approve: race+write") ||
				!strings.Contains(h.Falsification, "--approve race") ||
				!strings.Contains(h.Falsification, "parallel") {
				t.Errorf("P20 claim/falsification incomplete: %s | %s", h.Claim, h.Falsification)
			}
		}
	}
	for _, id := range []string{
		"pat.ssrf-redirect-to-marker", "pat.proto-pollution-json-merge",
		"pat.xxe-external-entity-marker", "pat.stored-xss-profile-field",
		"pat.race-coupon-double-redeem",
	} {
		if byPattern[id] != 1 {
			t.Errorf("%s hypothesis gin-ti %d want 1 (mile: %v)", id, byPattern[id], byPattern)
		}
	}
	// Journal reconcile: matched = pattern hypothesis
	// distinct, candidate 0 (cell nahi), falsified 0,
	// still-open = matched. Failed 0 timeout 0 -- journal
	// likhna safal, koi row ghayab nahi.
	dir := t.TempDir()
	matched, candidate, falsified, stillOpen, err := writePatternAccounting(dir, hyps, nil)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, n := range byPattern {
		total += n
	}
	if matched != total || candidate != 0 || falsified != 0 || stillOpen != matched {
		t.Errorf("journal matched=%d candidate=%d falsified=%d still-open=%d pattern-hyps=%d",
			matched, candidate, falsified, stillOpen, total)
	}
	data, err := os.ReadFile(filepath.Join(dir, "patterns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	rows := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" {
			rows++
		}
	}
	if rows != matched {
		t.Errorf("patterns.jsonl rows=%d matched=%d", rows, matched)
	}
	for _, id := range []string{"pat.ssrf-redirect-to-marker", "pat.race-coupon-double-redeem"} {
		if !strings.Contains(string(data), id) {
			t.Errorf("journal me %s nahi", id)
		}
	}
	t.Logf("production-shape pattern hyps=%v journal matched=%d candidate=%d falsified=%d still-open=%d failed=0 timeout=0",
		byPattern, matched, candidate, falsified, stillOpen)
}

// TestNext145OASTRecordCarriesPatternID: Record.PatternID
// additive, purane record parse, late-hit candidate
// pattern naam ke saath, reopen daava nahi.
func TestNext145OASTRecordCarriesPatternID(t *testing.T) {
	home := t.TempDir()
	rec := oast.Record{
		Token: oast.PointToken("s1"), Class: "ssrf", Hunter: "pattern",
		Method: "GET", Endpoint: "http://127.0.0.1/api/fetch-redirect",
		Param: "url", PatternID: "pat.ssrf-redirect-to-marker",
	}
	if strings.Contains(rec.Token, "pat.") {
		t.Fatalf("token me pattern naam ghus gaya, token opaque nahi: %s", rec.Token)
	}
	if err := oast.AppendRecord(home, rec); err != nil {
		t.Fatal(err)
	}
	// Purana record bina pattern_id ke bhi parse ho.
	old := `{"token":"old-tok-1","class":"ssrf","hunter":"H07","status":"pending"}` + "\n"
	f, err := os.OpenFile(oast.StorePath(home), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(old); err != nil {
		t.Fatal(err)
	}
	f.Close()
	recs, err := oast.LoadRecords(home)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]oast.Record{}
	for _, r := range recs {
		found[r.Token] = r
	}
	if found[rec.Token].PatternID != "pat.ssrf-redirect-to-marker" {
		t.Fatalf("PatternID round-trip fail: %+v", found[rec.Token])
	}
	if r, ok := found["old-tok-1"]; !ok || r.PatternID != "" {
		t.Fatalf("purana record parse fail: %+v ok=%v", r, ok)
	}
	// Late-hit candidate pattern naam ke saath, reopen
	// daava nahi.
	late := found[rec.Token]
	late.Status = "late-hit"
	late.Protocol = "http"
	late.Rung = "http"
	cand := oastLateCandidate(late)
	if !strings.Contains(cand.Proof, "pattern=pat.ssrf-redirect-to-marker") ||
		!strings.Contains(cand.Proof, "chain reopen daava nahi") {
		t.Errorf("late candidate proof pattern naam/reopen-seema nahi: %s", cand.Proof)
	}
	if cand.Severity != "Info" {
		t.Errorf("late candidate severity %s, ek signal confirmed nahi", cand.Severity)
	}
}
