package detect

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/intercept"
)

func testScope() *core.Scope {
	return &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 100, H1User: "kuashal",
		AllowedMethods: []string{"GET", "HEAD", "POST"}}
}

func testDetector(t *testing.T, srv *httptest.Server, approved bool) *Detector {
	_ = srv
	return NewDetector(Options{
		RunDir: t.TempDir(), OutDir: t.TempDir(), Scope: testScope(),
		Client: core.NewClient(testScope()), Approved: approved,
		ThinkTime: 0,
	})
}

// booleanFixture serves /item?id=<n> and is injectable when the
// query value contains "1=1" (the true leg returns the baseline
// row) and not when it contains "1=2" (the false leg returns a
// DIFFERENT row). That is the boolean-blind contract: true ≈
// baseline, false differs, repeat identical. A plain id returns
// the baseline row.
func booleanFixture(injectable bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case injectable && strings.Contains(id, "1=1"):
			w.Write([]byte("row: baseline"))
		case injectable && strings.Contains(id, "1=2"):
			w.Write([]byte("row: empty"))
		default:
			w.Write([]byte("row: baseline"))
		}
	}))
}

func pointFor(srv *httptest.Server) injectionPoint {
	return injectionPoint{
		rec: intercept.RecordedRequest{
			Method: "GET", URL: srv.URL + "/item?id=1",
			Query: map[string][]string{"id": {"1"}},
		},
		param: "id", loc: "query",
	}
}

func TestBooleanInjectableCandidate(t *testing.T) {
	srv := booleanFixture(true)
	defer srv.Close()
	d := testDetector(t, srv, false)
	pt := pointFor(srv)
	hit, errHit, detail := d.probeBoolean(pt, "GET")
	if !hit {
		t.Fatalf("injectable fixture: probeBoolean hit=false, want true (detail %s)", detail)
	}
	if errHit {
		t.Fatalf("injectable fixture: error-oracle hit, want false")
	}
	// The driver-level confirmation: boolean-pair alone is one
	// signal, so it must NOT confirm by itself.
	if conf := d.confirm([]Signal{SignalBooleanPair}, []string{"diffs.jsonl"}); conf.Verdict == "confirmed" {
		t.Fatalf("one signal confirmed, want refused (two-signal rule)")
	}
}

func TestBooleanNonInjectableNone(t *testing.T) {
	srv := booleanFixture(false)
	defer srv.Close()
	d := testDetector(t, srv, false)
	pt := pointFor(srv)
	hit, _, detail := d.probeBoolean(pt, "GET")
	if hit {
		t.Fatalf("non-injectable fixture: probeBoolean hit=true, want false (detail %s)", detail)
	}
}

// timingFixture sleeps 2.2s when the id value contains SLEEP(5)
// (the mutant), and returns immediately otherwise. 2.2s, not
// 5s: the arm's absolute floor is 2s, so the verdict is the
// same while the test stays fast.
func timingFixture() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "SLEEP(5)") {
			time.Sleep(2200 * time.Millisecond)
		}
		w.Write([]byte("row: baseline"))
	}))
}

func TestTimingSleepCandidate(t *testing.T) {
	srv := timingFixture()
	defer srv.Close()
	d := testDetector(t, srv, false)
	pt := pointFor(srv)
	// Five samples per side at 5s each is 50s of wall time in
	// the worst case; the arm samples the baseline 5x and the
	// mutant 5x, so allow the full timeout budget.
	st, verdict, _, err := d.probeTiming(pt, "GET")
	if err != nil {
		t.Fatalf("probeTiming error: %v", err)
	}
	if verdict != "candidate" {
		t.Fatalf("SLEEP(5) fixture: verdict %q, want candidate (reason %s)", verdict, TimingVerdictReason(st))
	}
	if st == nil || st.MutantMedian < 2*time.Second {
		t.Fatalf("mutant median %v, want >= 2s", st)
	}
	if len(st.Baseline) != TimingMinSamples || len(st.Mutant) != TimingMinSamples {
		t.Fatalf("samples baseline=%d mutant=%d, want %d each", len(st.Baseline), len(st.Mutant), TimingMinSamples)
	}
}

// jitterFixture returns immediately but with 0–800ms of jitter,
// simulating a noisy non-injectable endpoint.
func jitterFixture() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Duration(len(r.URL.Query().Get("id"))%8) * 100 * time.Millisecond)
		w.Write([]byte("row: baseline"))
	}))
}

func TestTimingJitterOnlyNoCandidate(t *testing.T) {
	srv := jitterFixture()
	defer srv.Close()
	for run := 0; run < 3; run++ {
		d := testDetector(t, srv, false)
		pt := pointFor(srv)
		st, verdict, _, err := d.probeTiming(pt, "GET")
		if err != nil {
			t.Fatalf("run %d: probeTiming error: %v", run, err)
		}
		if verdict == "candidate" {
			t.Fatalf("run %d: jitter-only fixture produced a candidate (reason %s)", run, TimingVerdictReason(st))
		}
	}
}

// A single sample per side must be refused (error, never a
// candidate) — the median of one sample is not a statistic.
func TestTimingSingleSampleRefused(t *testing.T) {
	_, verdict, err := TimingVerdict(
		[]time.Duration{120 * time.Millisecond},
		[]time.Duration{6 * time.Second},
	)
	if err == nil {
		t.Fatalf("single-sample timing: no error, want refusal (verdict %q)", verdict)
	}
	if !strings.Contains(err.Error(), "need >=") {
		t.Fatalf("single-sample timing: error %v, want the >=%d samples refusal", err, TimingMinSamples)
	}
}

func TestTimingVerdictRatios(t *testing.T) {
	base := []time.Duration{100 * time.Millisecond, 110 * time.Millisecond, 105 * time.Millisecond, 95 * time.Millisecond, 102 * time.Millisecond}
	mut := []time.Duration{5100 * time.Millisecond, 5200 * time.Millisecond, 5050 * time.Millisecond, 5150 * time.Millisecond, 5080 * time.Millisecond}
	st, verdict, err := TimingVerdict(base, mut)
	if err != nil {
		t.Fatalf("TimingVerdict error: %v", err)
	}
	if verdict != "candidate" {
		t.Fatalf("5s vs 100ms: verdict %q, want candidate (%s)", verdict, TimingVerdictReason(st))
	}
	// 2x only: fails the 3x ratio.
	mut2 := []time.Duration{200 * time.Millisecond, 210 * time.Millisecond, 205 * time.Millisecond, 195 * time.Millisecond, 202 * time.Millisecond}
	if _, verdict, err := TimingVerdict(base, mut2); err != nil || verdict == "candidate" {
		t.Fatalf("2x ratio: verdict %q err %v, want none", verdict, err)
	}
	// Overlapping IQRs: mutant median is 3x the baseline and
	// above the 2s floor, but the distributions overlap
	// (mutant Q1 2050ms <= baseline Q3 2550ms) — refused.
	base3 := []time.Duration{100 * time.Millisecond, 800 * time.Millisecond, 1500 * time.Millisecond, 2200 * time.Millisecond, 2900 * time.Millisecond}
	mut3 := []time.Duration{2000 * time.Millisecond, 2100 * time.Millisecond, 4600 * time.Millisecond, 4700 * time.Millisecond, 4800 * time.Millisecond}
	if _, verdict, err := TimingVerdict(base3, mut3); err != nil || verdict == "candidate" {
		t.Fatalf("overlapping IQRs: verdict %q err %v, want none", verdict, err)
	}
}

func TestErrorOracleSupportingOnly(t *testing.T) {
	dialect, hit := ErrorOracle("normal page", "You have an error in your SQL syntax near 'x'")
	if !hit || dialect == "" {
		t.Fatalf("mysql syntax error: hit=%v dialect=%q, want hit with a dialect", hit, dialect)
	}
	// Present in the baseline too: not a signal.
	if _, hit := ErrorOracle("You have an error in your SQL syntax", "You have an error in your SQL syntax"); hit {
		t.Fatal("error text present in the baseline must not count as an oracle hit")
	}
	// No error text at all: no hit.
	if _, hit := ErrorOracle("normal page", "normal page too"); hit {
		t.Fatal("clean bodies must not produce an oracle hit")
	}
}

func TestBooleanPairsContextMatched(t *testing.T) {
	pairs := BooleanPairs()
	if len(pairs) == 0 {
		t.Fatal("BooleanPairs returned no pairs")
	}
	seen := map[string]bool{}
	for _, p := range pairs {
		if p.True == "" || p.False == "" {
			t.Fatalf("pair %+v has an empty leg", p)
		}
		seen[p.Context] = true
	}
	for _, want := range []string{"numeric", "string", "like", "case-order-by"} {
		if !seen[want] {
			t.Errorf("BooleanPairs missing context %q", want)
		}
	}
}
