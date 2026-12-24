package events

import (
	"strings"
	"sync"
	"testing"
)

func laneDEmitter(t *testing.T) string {
	t.Helper()
	ResetProgress()
	dir := t.TempDir()
	e, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	SetCurrent(e)
	t.Cleanup(func() {
		_ = e.Close()
		SetCurrent(nil)
		ResetProgress()
	})
	return dir
}

// D2: N concurrent payload sends => counter == payload_sent
// journal events == N (single source, race-safe).
func TestPayloadCountSingleSourceLaneD(t *testing.T) {
	dir := laneDEmitter(t)
	const n = 200
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			Emit(Payload("sqli", "q", "magic:sqli", "", "https://example.test/x?q=1", 200, 1))
		}()
	}
	wg.Wait()
	if got := PayloadCount(); got != n {
		t.Fatalf("PayloadCount=%d want %d", got, n)
	}
	evs, err := ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	journal := 0
	for _, ev := range evs {
		if ev.Type == TypePayloadSent {
			journal++
		}
	}
	if journal != n {
		t.Fatalf("journal payload_sent=%d want %d", journal, n)
	}
}

// C2/C3: standard cap notes ledger structured records with exact
// counts (params 8/29, responses 12/492, JS chunks 8/196), and
// repeats dedup to one distinct record per owner+total.
func TestCapLedgerParseLaneD(t *testing.T) {
	laneDEmitter(t)
	detail := "css-injection: probed 8 of 29 param points (cap 8, rest not probed); " +
		"insecure-deserialization: scanned 12 of 492 eligible responses (cap 12); " +
		"js chunks: 196 in-scope chunks, budget capped at 8 (app-code first)"
	Emit(HunterResult("BC01", 0, true, 1, detail))
	Emit(HunterResult("BC01", 0, true, 1, detail)) // repeat: dedup
	recs := CapRecords()
	if len(recs) != 3 {
		t.Fatalf("cap records=%d want 3 distinct: %+v", len(recs), recs)
	}
	want := map[string][3]int{ // owner -> cap,total,sampled
		"css-injection":            {8, 29, 8},
		"insecure-deserialization": {12, 492, 12},
		"js-chunks":                {8, 196, 8},
	}
	for _, r := range recs {
		w, ok := want[r.Owner]
		if !ok {
			t.Fatalf("unexpected cap owner %q", r.Owner)
		}
		if r.Cap != w[0] || r.Total != w[1] || r.Sampled != w[2] {
			t.Fatalf("%s cap/total/sampled=%d/%d/%d want %d/%d/%d",
				r.Owner, r.Cap, r.Total, r.Sampled, w[0], w[1], w[2])
		}
	}
	// A cap that did not truncate records nothing.
	if RecordCap("no-truncation", 8, 8, 8, "x") {
		t.Fatal("sampled==total must not ledger a fake cap")
	}
}

// E1/E2/E5: 401 bucket pattern dedup, banner without session,
// absent with session, IDOR plan arms.
func TestAuthBucketBannerPlanLaneD(t *testing.T) {
	laneDEmitter(t)
	for i := 0; i < 5; i++ {
		Emit(Request("GET", "https://example.test/api/orders/1001", 401, 1))
		Emit(Request("GET", "https://example.test/api/orders/2002", 401, 1))
	}
	Emit(Request("GET", "https://example.test/api/me", 403, 1))
	Emit(Request("GET", "https://example.test/", 200, 1))
	patterns, raw := AuthSurface()
	if raw != 11 {
		t.Fatalf("raw 401/403=%d want 11", raw)
	}
	if len(patterns) != 2 {
		t.Fatalf("distinct patterns=%d want 2: %+v", len(patterns), patterns)
	}
	if patterns[0].Pattern != "/api/orders/{id}" || patterns[0].Count != 10 {
		t.Fatalf("top pattern=%+v want /api/orders/{id} x10", patterns[0])
	}
	banner := AuthCoverageBanner(0, raw, len(patterns))
	if !strings.Contains(banner, "Authenticated surface NOT tested") ||
		!strings.Contains(banner, "IDOR/access-control coverage 0") {
		t.Fatalf("banner missing hole text: %q", banner)
	}
	if got := AuthCoverageBanner(2, raw, len(patterns)); got != "" {
		t.Fatalf("banner with sessions=%q want empty", got)
	}
	plan := IDORPlan(patterns)
	if len(plan) != 2 || len(plan[0].Arms) != 3 ||
		plan[0].Arms[0] != "test-a" || plan[0].Arms[1] != "test-b" || plan[0].Arms[2] != "no-session" {
		t.Fatalf("idor plan=%+v", plan)
	}
}
