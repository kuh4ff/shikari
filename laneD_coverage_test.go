package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"shikari/core/events"
)

func laneDRootSetup(t *testing.T) string {
	t.Helper()
	events.ResetProgress()
	dir := t.TempDir()
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	events.SetStep("hunt")
	t.Cleanup(func() {
		_ = em.Close()
		events.SetCurrent(nil)
		events.ResetProgress()
	})
	return dir
}

// D1/D2: payload-stats total == payload_sent journal count == N,
// concurrent sends included; breakdown sums to the same total.
func TestPayloadStatsSingleSourceLaneD(t *testing.T) {
	dir := laneDRootSetup(t)
	const n = 120
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			events.Emit(events.Payload("sqli", "q", "magic:sqli", "", "https://example.test/x?q=1", 200, 1))
		}()
	}
	wg.Wait()
	// Stale breakdown args (the old second counter) must not win.
	writePayloadStatsDeep(dir, true, 10, 5, 2, 3, 20)
	data, err := os.ReadFile(filepath.Join(dir, "payload-stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	num := func(k string) int { return int(m[k].(float64)) }
	if num("probes_sent_total") != n || num("payload_sent_events") != n {
		t.Fatalf("stats total=%d events=%d want %d", num("probes_sent_total"), num("payload_sent_events"), n)
	}
	if sum := num("probes_sent_get") + num("probes_sent_post") + num("probes_sent_ws"); sum != n {
		t.Fatalf("breakdown sum=%d want %d", sum, n)
	}
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	journal := 0
	for _, ev := range evs {
		if ev.Type == events.TypePayloadSent {
			journal++
		}
	}
	if journal != n {
		t.Fatalf("journal payload_sent=%d want %d", journal, n)
	}
}

// E2/E4/E5: no session => banner + auth-surface.json with IDOR
// plan + BLOCKED named; session present => banner absent.
// Report suffix carries the hole from the journal alone.
func TestAuthCoverageBannerLaneD(t *testing.T) {
	dir := laneDRootSetup(t)
	for i := 0; i < 3; i++ {
		events.Emit(events.Request("GET", "https://example.test/api/orders/1001", 401, 1))
	}
	banner := writeAuthCoverage(dir, 0)
	if !strings.Contains(banner, "Authenticated surface NOT tested") {
		t.Fatalf("banner=%q", banner)
	}
	data, err := os.ReadFile(filepath.Join(dir, "auth-surface.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec authSurfaceFile
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.DistinctPatterns != 1 || rec.RawUnauth != 3 || len(rec.IDORPlan) != 1 ||
		!strings.Contains(rec.Blocked, "BLOCKED") {
		t.Fatalf("auth-surface=%+v", rec)
	}
	if suffix := coverageTruthSuffix(dir); !strings.Contains(suffix, "Authenticated surface NOT tested") {
		t.Fatalf("report suffix missing banner: %q", suffix)
	}
	if got := writeAuthCoverage(dir, 2); got != "" {
		t.Fatalf("banner with sessions=%q want empty", got)
	}
	if prompt := authSessionPrompt(0); !strings.Contains(prompt, "test-a") {
		t.Fatalf("session prompt=%q", prompt)
	}
	if prompt := authSessionPrompt(2); prompt != "" {
		t.Fatalf("prompt with sessions=%q want empty", prompt)
	}
}
