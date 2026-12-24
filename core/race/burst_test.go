package race

// burst_test.go — burst driver tests against a deterministic
// race fixture app (DESIGN.md §7.7).
//
// The fixture is a coupon-redeem app with a check-then-act
// flaw: POST /redeem checks "already redeemed?", holds the
// window open, then applies. Vulnerable: the check and the
// apply are unsynchronised, so all concurrent requests pass
// the check and the effect applies once per request. The
// window is SYNCHRONISATION, not a sleep: a request that
// passes the check waits until every expected burst request
// has also passed it (bounded by a deadline), so the verdict
// cannot flip to race-lost merely because a loaded machine
// staggered arrivals past a fixed 5 ms sleep (the old window;
// full-suite runs intermittently produced RaceWon=0 that way
// in whichever engine test lost the scheduling lottery).
// Fixed: the same check under a mutex, so exactly one
// applies. The counter itself uses atomics in the
// vulnerable app (no Go data race — the race is in the
// application logic, which is the point), plain fields +
// mutex in the fixed app. Both are clean under
// `go test -race`.
//
// The verdict tests live here (burst level) and in
// race_test.go (engine level). The key assertion of this
// file: the verdict comes from the STATE, never from the
// response statuses — the all-200-but-once fixture returns
// 200 to every request yet yields race-lost.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/events"
)

func testScope() *core.Scope {
	return &core.Scope{
		Target:          "127.0.0.1",
		RateLimitPerSec: 100,
		AllowedMethods:  []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
	}
}

func testRunner() *Runner {
	return &Runner{Scope: testScope(), StateClient: core.NewClient(testScope()), H1User: "kuashal"}
}

// redeemFixture is the deterministic race fixture. locked
// selects the fixed app (mutex around check+apply);
// unlocked is the vulnerable app. count is the state the
// verdict reads (GET /state returns {"redeemed": count}).
type redeemFixture struct {
	locked bool
	// burst is the number of concurrent first-round requests
	// expected to pass the check together (10 for a normal
	// burst, 2 for the TOCTOU pair). Zero means the minimum
	// race proof (2) -- refusal tests never send, so they do
	// not set it.
	burst    int
	mu       sync.Mutex
	redeemed bool
	count    int64        // plain field, guarded by mu when locked
	checked  atomic.Int64 // unlocked app: requests that passed the check
	// Atomic mirrors for the unlocked app (no Go data race
	// while the application-level race stays real).
	atomicRedeemed atomic.Bool
	atomicCount    atomic.Int64
	hits           atomic.Int64 // POST /redeem calls received
}

func (f *redeemFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Suffix match so the same fixture serves /redeem and
	// payment-looking paths such as /pay/redeem (the
	// engine's payment-gate test races the latter).
	switch {
	case strings.HasSuffix(r.URL.Path, "/redeem"):
		f.hits.Add(1)
		if f.locked {
			f.mu.Lock()
			defer f.mu.Unlock()
			if !f.redeemed {
				time.Sleep(5 * time.Millisecond)
				f.redeemed = true
				f.count++
			}
		} else {
			if !f.atomicRedeemed.Load() {
				f.holdWindow()
				f.atomicRedeemed.Store(true)
				f.atomicCount.Add(1)
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	case strings.HasSuffix(r.URL.Path, "/state"):
		var n int64
		if f.locked {
			f.mu.Lock()
			n = f.count
			f.mu.Unlock()
		} else {
			n = f.atomicCount.Load()
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"redeemed":%d}`, n)
	default:
		http.NotFound(w, r)
	}
}

// holdWindow keeps the check-then-act window open until
// every expected burst request has passed the check, so all
// of them apply the effect. The deadline bounds the wait if
// a request never arrives (the round then applies with
// whoever did arrive, and the sent-count assertions report
// the shortfall) -- it is a hang guard, not the window: on
// any machine that can run the burst at all, arrivals land
// orders of magnitude inside it.
func (f *redeemFixture) holdWindow() {
	want := int64(f.burst)
	if want < 2 {
		want = 2
	}
	f.checked.Add(1)
	deadline := time.Now().Add(10 * time.Second)
	for f.checked.Load() < want && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
}

func redeemSpecs(base string, n int) []RequestSpec {
	specs := make([]RequestSpec, 0, n)
	for i := 0; i < n; i++ {
		specs = append(specs, RequestSpec{
			Method:      "POST",
			URL:         base + "/redeem",
			Headers:     map[string]string{"Content-Type": "application/json"},
			Body:        []byte(`{"coupon":"TEST10"}`),
			ContentType: "application/json",
		})
	}
	return specs
}

func redeemState(base string) StateSpec {
	return StateSpec{URL: base + "/state", Field: "redeemed", Mode: "count"}
}

// TestBurstVulnerableRedeemIsRaceWon is the positive
// control: the unsynchronised check-then-act applies the
// effect ~10 times in one burst of 10 → race-won.
func TestBurstVulnerableRedeemIsRaceWon(t *testing.T) {
	fx := &redeemFixture{burst: 10}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	r := testRunner()
	ctx, cancel := context.WithTimeout(context.Background(), RoundTimeout)
	defer cancel()
	rr, err := r.RunRound(ctx, redeemSpecs(srv.URL, 10), redeemState(srv.URL), nil)
	if err != nil {
		t.Fatalf("RunRound: %v", err)
	}
	if rr.Verdict != "race-won" {
		t.Fatalf("verdict = %q, want race-won (applied %.0f, pre %.0f post %.0f)", rr.Verdict, rr.Applied, rr.PreState.Value, rr.PostState.Value)
	}
	if rr.Applied < 2 {
		t.Fatalf("applied = %.0f, want >= 2", rr.Applied)
	}
	if rr.Sent != rr.Authorised || rr.Sent != 10 {
		t.Fatalf("sent %d authorised %d, want 10/10", rr.Sent, rr.Authorised)
	}
	if fx.hits.Load() != 10 {
		t.Fatalf("fixture received %d POSTs, want 10", fx.hits.Load())
	}
}

// TestBurstFixedRedeemIsRaceLost is the negative control:
// the mutex serialises the check, exactly one applies →
// race-lost, even though all 10 requests return 200.
func TestBurstFixedRedeemIsRaceLost(t *testing.T) {
	fx := &redeemFixture{locked: true}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	r := testRunner()
	ctx, cancel := context.WithTimeout(context.Background(), RoundTimeout)
	defer cancel()
	rr, err := r.RunRound(ctx, redeemSpecs(srv.URL, 10), redeemState(srv.URL), nil)
	if err != nil {
		t.Fatalf("RunRound: %v", err)
	}
	if rr.Verdict != "race-lost" {
		t.Fatalf("verdict = %q, want race-lost (applied %.0f)", rr.Verdict, rr.Applied)
	}
	if rr.Applied != 1 {
		t.Fatalf("applied = %.0f, want exactly 1", rr.Applied)
	}
	// All 10 requests still returned 200 — the verdict
	// comes from the state, not the statuses.
	for _, res := range rr.Results {
		if res.Status != 200 {
			t.Fatalf("result %d status %d, want 200 (the fixture answers 200 to every request)", res.Index, res.Status)
		}
	}
}

// TestBurstAll200ButOnceProvesStateVerdict: a server that
// answers 200 to every request but applies the effect once
// (a correctly-synchronised single-use coupon) must yield
// race-lost. If the verdict ever came from statuses, this
// test would fail — it is the guard against the most
// tempting wrong implementation.
func TestBurstAll200ButOnceProvesStateVerdict(t *testing.T) {
	// Reuse the fixed fixture: it answers 200 to all 10
	// and applies once. The assertion that matters is the
	// combination (all-200 AND race-lost).
	fx := &redeemFixture{locked: true}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	r := testRunner()
	ctx, cancel := context.WithTimeout(context.Background(), RoundTimeout)
	defer cancel()
	rr, err := r.RunRound(ctx, redeemSpecs(srv.URL, 10), redeemState(srv.URL), nil)
	if err != nil {
		t.Fatalf("RunRound: %v", err)
	}
	all200 := true
	for _, res := range rr.Results {
		if res.Status != 200 {
			all200 = false
		}
	}
	if !all200 {
		t.Fatalf("fixture did not answer 200 to every request — the test setup is wrong")
	}
	if rr.Verdict != "race-lost" {
		t.Fatalf("verdict = %q with all-200 responses, want race-lost (state proves one application)", rr.Verdict)
	}
}

// TestBurstDebitMode: a balance that must fall by exactly 1
// per application. The vulnerable app drops it ~10 times in
// one burst (applied = pre - post >= 2) → race-won.
func TestBurstDebitMode(t *testing.T) {
	var balance atomic.Int64
	var spent atomic.Bool
	balance.Store(100)
	mux := http.NewServeMux()
	mux.HandleFunc("/spend", func(w http.ResponseWriter, r *http.Request) {
		// Unsynchronised check-then-act on the balance.
		if balance.Load() > 0 {
			time.Sleep(5 * time.Millisecond)
			balance.Add(-1)
			spent.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/balance", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"balance":%d}`, balance.Load())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r := testRunner()
	specs := redeemSpecs(srv.URL, 10)
	for i := range specs {
		specs[i].URL = srv.URL + "/spend"
	}
	ctx, cancel := context.WithTimeout(context.Background(), RoundTimeout)
	defer cancel()
	rr, err := r.RunRound(ctx, specs, StateSpec{URL: srv.URL + "/balance", Field: "balance", Mode: "debit"}, nil)
	if err != nil {
		t.Fatalf("RunRound: %v", err)
	}
	if rr.Verdict != "race-won" {
		t.Fatalf("verdict = %q, want race-won (applied %.0f, pre %.0f post %.0f)", rr.Verdict, rr.Applied, rr.PreState.Value, rr.PostState.Value)
	}
	if !spent.Load() {
		t.Fatalf("spend never applied — the fixture is wrong")
	}
}

// TestBurstStateUnreadableIsInconclusive: the state field
// is absent → no verdict is possible → inconclusive (never
// a fabricated race-won or race-lost).
func TestBurstStateUnreadableIsInconclusive(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/redeem", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/state", func(w http.ResponseWriter, r *http.Request) {
		// No "redeemed" field at all.
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"other":1}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r := testRunner()
	ctx, cancel := context.WithTimeout(context.Background(), RoundTimeout)
	defer cancel()
	rr, err := r.RunRound(ctx, redeemSpecs(srv.URL, 10), redeemState(srv.URL), nil)
	if err != nil {
		t.Fatalf("RunRound: %v", err)
	}
	if rr.Verdict != "inconclusive" {
		t.Fatalf("verdict = %q, want inconclusive (state field absent)", rr.Verdict)
	}
	if rr.Applied != -1 {
		t.Fatalf("applied = %.0f, want -1 (unreadable state)", rr.Applied)
	}
}

// TestBurstPreStateUnreadableSkipsBurst: when the PRE-state
// read fails, the burst must not run at all — sending
// without a readable baseline would burn the operation
// with no verdict possible. The round is inconclusive
// with Sent == 0 (Authorised still records what was
// permitted, so the audit shows the gap).
func TestBurstPreStateUnreadableSkipsBurst(t *testing.T) {
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/redeem", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/state", func(w http.ResponseWriter, r *http.Request) {
		// The state endpoint is down (500) — the pre-state
		// read fails before any burst request is sent.
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"state store down"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r := testRunner()
	ctx, cancel := context.WithTimeout(context.Background(), RoundTimeout)
	defer cancel()
	rr, err := r.RunRound(ctx, redeemSpecs(srv.URL, 10), redeemState(srv.URL), nil)
	if err != nil {
		t.Fatalf("RunRound: %v", err)
	}
	if rr.Verdict != "inconclusive" {
		t.Fatalf("verdict = %q, want inconclusive (pre-state unreadable)", rr.Verdict)
	}
	if rr.Sent != 0 {
		t.Fatalf("sent = %d, want 0 (burst skipped when the pre-state is unreadable)", rr.Sent)
	}
	if rr.Authorised != 10 {
		t.Fatalf("authorised = %d, want 10 (the audit must show what was permitted)", rr.Authorised)
	}
	if hits.Load() != 0 {
		t.Fatalf("fixture received %d POSTs, want 0", hits.Load())
	}
}

// TestBurstOutOfScopeSendsNothing: an out-of-scope target
// is refused before any send — the fixture counter proves
// zero requests left the runner.
func TestBurstOutOfScopeSendsNothing(t *testing.T) {
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r := testRunner()
	// The scope allows 127.0.0.1 only; example.com is out
	// of scope. The state URL is in-scope so the refusal
	// must come from the TARGET check, not the state check.
	specs := redeemSpecs("http://example.com", 10)
	ctx, cancel := context.WithTimeout(context.Background(), RoundTimeout)
	defer cancel()
	_, err := r.RunRound(ctx, specs, redeemState(srv.URL), nil)
	if err == nil {
		t.Fatalf("RunRound out-of-scope: want error, got nil")
	}
	if hits.Load() != 0 {
		t.Fatalf("fixture received %d requests, want 0 (refusal must precede any send)", hits.Load())
	}
}

// TestBurstStartSpreadP95 is the simultaneity acceptance
// (DESIGN §7.7): p95 of the start offsets < 50 ms on
// localhost. Up to 3 attempts; every spread is recorded in
// the failure message so a genuine failure is diagnosable,
// not hidden.
func TestBurstStartSpreadP95(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`ok`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r := testRunner()
	var spreads []float64
	for attempt := 0; attempt < 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), RoundTimeout)
		rr, err := r.RunRound(ctx, redeemSpecs(srv.URL, 10), redeemState(srv.URL), nil)
		cancel()
		if err != nil {
			t.Fatalf("RunRound attempt %d: %v", attempt+1, err)
		}
		spreads = append(spreads, rr.StartSpreadP95Ms)
		if rr.StartSpreadP95Ms < 50 {
			return // pass
		}
	}
	t.Fatalf("start-spread p95 >= 50 ms on all 3 attempts (spreads %v ms) — the start gate is not tight", spreads)
}

// TestReadStateParsesNumbers pins the state reader: a
// numeric field reads OK, a missing field and a
// non-numeric field both read not-OK with a note.
func TestReadStateParsesNumbers(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/num", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"redeemed":7}`))
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"other":1}`))
	})
	mux.HandleFunc("/str", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"redeemed":"seven"}`))
	})
	mux.HandleFunc("/badjson", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`not json`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r := testRunner()
	ctx := context.Background()
	got := r.readState(ctx, StateSpec{URL: srv.URL + "/num", Field: "redeemed", Mode: "count"}, nil)
	if !got.OK || got.Value != 7 {
		t.Fatalf("numeric field: OK=%v value=%v, want OK=true value=7", got.OK, got.Value)
	}
	for _, path := range []string{"/missing", "/str", "/badjson"} {
		got := r.readState(ctx, StateSpec{URL: srv.URL + path, Field: "redeemed", Mode: "count"}, nil)
		if got.OK {
			t.Fatalf("%s: OK=true, want false (note %q)", path, got.Note)
		}
		if got.Note == "" {
			t.Fatalf("%s: empty note — an unreadable state must say why", path)
		}
	}
}

// TestRaceResultEventShape pins the race_result event
// (DESIGN §2.5): type, item, verdict, and a detail that
// carries the burst size and the applied count — never a
// response body.
func TestRaceResultEventShape(t *testing.T) {
	ev := events.RaceResult("req-redeem", 10, 7, "race-won", "races.jsonl round 1 applied 7")
	if ev.Type != events.TypeRaceResult {
		t.Fatalf("event type %q, want %q", ev.Type, events.TypeRaceResult)
	}
	if ev.Verdict != "race-won" {
		t.Fatalf("event verdict %q, want race-won", ev.Verdict)
	}
	if ev.Item != "req-redeem" {
		t.Fatalf("event item %q, want req-redeem", ev.Item)
	}
	if ev.Detail == "" {
		t.Fatalf("event detail is empty — it must carry the burst size and the applied count")
	}
}
