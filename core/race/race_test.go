package race

// race_test.go — engine tests (DESIGN.md §7). The engine
// is tested end-to-end against the same deterministic
// fixture app as the burst tests, through a real run dir
// (requests.jsonl + flows.json + sessions/) — the same
// shapes the R1 proxy and the R3 learner write. Every
// refusal test asserts ZERO fixture hits: a refusal that
// still sends is not a refusal.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/flow"
	"shikari/core/intercept"
)

// raceRunDir writes a run dir with one recorded request per
// entry in reqs (id -> path) and one flow covering them all.
// auth marks every request AuthRequired. The caller passes
// the fixture server URL; the run dir is under t.TempDir().
func raceRunDir(t *testing.T, srvURL string, auth bool, reqPaths map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var lines []string
	var steps []flow.Step
	for id, path := range reqPaths {
		rec := intercept.RecordedRequest{
			ID:           id,
			Ts:           time.Now(),
			Method:       "POST",
			URL:          srvURL + path,
			Host:         "127.0.0.1",
			Path:         path,
			Headers:      map[string]string{"Content-Type": "application/json"},
			BodyRaw:      `{"coupon":"TEST10"}`,
			AuthRequired: auth,
		}
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal request %s: %v", id, err)
		}
		lines = append(lines, string(data))
		steps = append(steps, flow.Step{RequestID: id, Method: "POST", Path: path, StateChanging: true, AuthRequired: auth})
	}
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write requests.jsonl: %v", err)
	}
	flows := []flow.Flow{{FlowID: "flow-1", SessionID: "test", SessionLabel: "attributed", Steps: steps, LearnedFrom: "traffic"}}
	data, err := json.Marshal(flows)
	if err != nil {
		t.Fatalf("marshal flows: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "flows.json"), data, 0o644); err != nil {
		t.Fatalf("write flows.json: %v", err)
	}
	return dir
}

// raceSessionFile writes a 0600 session file for account
// "a" under <dir>/sessions/ (the R1 proxy shape).
func raceSessionFile(t *testing.T, dir string) string {
	t.Helper()
	sf := intercept.SessionFile{
		Account:    "a",
		SessionID:  "test-a",
		CapturedAt: time.Now(),
		Source:     "test",
		Hosts: map[string]intercept.SessionHost{
			"127.0.0.1": {Cookies: map[string]string{"session": "sess-a"}},
		},
	}
	data, err := json.Marshal(sf)
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sessions"), 0o755); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}
	path := filepath.Join(dir, "sessions", "a.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write session: %v", err)
	}
	return path
}

func raceEngine(dir, reqID string, approved bool) *Engine {
	return &Engine{
		RunDir:    dir,
		RunID:     "test-run",
		RequestID: reqID,
		Burst:     10,
		Rounds:    3,
		State:     StateSpec{URL: "", Field: "redeemed", Mode: "count"},
		Approved:  approved,
		Scope:     testScope(),
		Client:    core.NewClient(testScope()),
		H1User:    "kuashal",
		Emit:      func(events.Event) {},
	}
}

// TestEngineVulnerableRedeemRaceWon is the engine-level
// positive control: 3 rounds x burst 10 against the
// vulnerable fixture → 1 race-won round, 1 distinct
// operation, authorised == sent == 30, evidence files
// written.
//
// RaceWon is 1, not 3, and that is CORRECT: the fixture
// models a single-use coupon. Round 1 wins (the effect
// applies ~10 times); rounds 2–3 see pre == post (the
// coupon is already spent → applied 0 → inconclusive, NOT
// race-lost). A multi-round all-won run needs a fresh
// redeemable per round (a new order/coupon each round) —
// see TestEngineDebitMultiRoundRaceWon for the multi-use
// shape.
func TestEngineVulnerableRedeemRaceWon(t *testing.T) {
	fx := &redeemFixture{burst: 10}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-redeem": "/redeem"})
	eng := raceEngine(dir, "req-redeem", true)
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason != "" {
		t.Fatalf("NotRunReason = %q, want empty", sum.NotRunReason)
	}
	if sum.RaceWon != 1 || sum.Inconclusive != 2 {
		t.Fatalf("RaceWon %d Inconclusive %d, want 1/2 (single-use coupon: round 1 wins, rounds 2-3 see it spent)", sum.RaceWon, sum.Inconclusive)
	}
	if len(sum.DistinctWon) != 1 || sum.DistinctWon[0] != "req-redeem" {
		t.Fatalf("DistinctWon = %v, want [req-redeem]", sum.DistinctWon)
	}
	if sum.TotalAuthorised != 30 || sum.TotalSent != 30 {
		t.Fatalf("authorised %d sent %d, want 30/30", sum.TotalAuthorised, sum.TotalSent)
	}
	for _, name := range []string{"races.jsonl", "race-candidates.md", "summary.json", "summary.md"} {
		if _, err := os.Stat(filepath.Join(dir, "race", name)); err != nil {
			t.Fatalf("evidence %s missing: %v", name, err)
		}
	}
	// races.jsonl holds exactly 3 round records.
	data, err := os.ReadFile(filepath.Join(dir, "race", "races.jsonl"))
	if err != nil {
		t.Fatalf("read races.jsonl: %v", err)
	}
	if lines := strings.Count(strings.TrimSpace(string(data)), "\n") + 1; lines != 3 {
		t.Fatalf("races.jsonl has %d lines, want 3", lines)
	}
}

// TestEngineFixedRedeemRaceLost is the engine-level
// negative control: the fixed fixture serialises the burst
// → round 1 race-lost (exactly one application), rounds
// 2–3 inconclusive (the coupon is spent), zero distinct
// winners.
func TestEngineFixedRedeemRaceLost(t *testing.T) {
	fx := &redeemFixture{locked: true}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-redeem": "/redeem"})
	eng := raceEngine(dir, "req-redeem", true)
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason != "" {
		t.Fatalf("NotRunReason = %q, want empty", sum.NotRunReason)
	}
	if sum.RaceLost != 1 || sum.Inconclusive != 2 || sum.RaceWon != 0 {
		t.Fatalf("RaceWon %d RaceLost %d Inconclusive %d, want 0/1/2", sum.RaceWon, sum.RaceLost, sum.Inconclusive)
	}
	if len(sum.DistinctWon) != 0 {
		t.Fatalf("DistinctWon = %v, want empty", sum.DistinctWon)
	}
	candidates, err := os.ReadFile(filepath.Join(dir, "race", "race-candidates.md"))
	if err != nil {
		t.Fatalf("read candidates: %v", err)
	}
	if !strings.Contains(string(candidates), "No race-won rounds") {
		t.Fatalf("candidates file does not say the run found nothing: %q", string(candidates))
	}
}

// TestEngineDebitMultiRoundRaceWon is the multi-use shape:
// a balance that must fall by exactly 1 per application.
// Unlike a single-use coupon, a balance can win every
// round — 3 rounds x burst 10 against the vulnerable
// debit fixture → 3 race-won rounds, balance 100 → ~70.
func TestEngineDebitMultiRoundRaceWon(t *testing.T) {
	var balance atomic.Int64
	balance.Store(100)
	mux := http.NewServeMux()
	mux.HandleFunc("/spend", func(w http.ResponseWriter, r *http.Request) {
		if balance.Load() > 0 {
			time.Sleep(5 * time.Millisecond)
			balance.Add(-1)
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
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-spend": "/spend"})
	eng := raceEngine(dir, "req-spend", true)
	eng.State = StateSpec{URL: srv.URL + "/balance", Field: "balance", Mode: "debit"}
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason != "" {
		t.Fatalf("NotRunReason = %q, want empty", sum.NotRunReason)
	}
	if sum.RaceWon != 3 {
		t.Fatalf("RaceWon = %d, want 3 (multi-use balance wins every round)", sum.RaceWon)
	}
	if balance.Load() > 80 {
		t.Fatalf("balance = %d, want <= 80 (each round should debit ~10)", balance.Load())
	}
}

// TestEngineGateRefusesWithoutApprove: no --approve race →
// NotRunReason AND zero fixture hits. The gate is the
// first check in Run — before any session load, before any
// send.
func TestEngineGateRefusesWithoutApprove(t *testing.T) {
	fx := &redeemFixture{}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-redeem": "/redeem"})
	eng := raceEngine(dir, "req-redeem", false)
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason == "" {
		t.Fatalf("NotRunReason empty — the gate did not refuse")
	}
	if fx.hits.Load() != 0 {
		t.Fatalf("fixture received %d POSTs, want 0 (gate refusal must precede any send)", fx.hits.Load())
	}
}

// TestEngineCapsRefuse: burst 21 is out of bounds →
// NotRunReason AND zero fixture hits.
func TestEngineCapsRefuse(t *testing.T) {
	fx := &redeemFixture{}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-redeem": "/redeem"})
	eng := raceEngine(dir, "req-redeem", true)
	eng.State.URL = srv.URL + "/state"
	eng.Burst = 21
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason == "" {
		t.Fatalf("NotRunReason empty — burst 21 must be refused")
	}
	if fx.hits.Load() != 0 {
		t.Fatalf("fixture received %d POSTs, want 0", fx.hits.Load())
	}
}

// TestEngineMissingStateRefuses: no --state-url →
// NotRunReason AND zero fixture hits. No state definition
// means no verdict is possible.
func TestEngineMissingStateRefuses(t *testing.T) {
	fx := &redeemFixture{}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-redeem": "/redeem"})
	eng := raceEngine(dir, "req-redeem", true)
	// State.URL stays "" — the refusal under test.
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason == "" {
		t.Fatalf("NotRunReason empty — a missing state URL must be refused")
	}
	if fx.hits.Load() != 0 {
		t.Fatalf("fixture received %d POSTs, want 0", fx.hits.Load())
	}
}

// TestEngineNotInFlowRefuses: the request is recorded but
// is not a step in any learned flow → refused (R1∩R3),
// zero sends.
func TestEngineNotInFlowRefuses(t *testing.T) {
	fx := &redeemFixture{}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-redeem": "/redeem"})
	// Overwrite flows.json with a flow that does NOT cover
	// req-redeem.
	flows := []flow.Flow{{FlowID: "flow-1", Steps: []flow.Step{{RequestID: "req-other", Method: "POST", Path: "/other"}}}}
	data, _ := json.Marshal(flows)
	if err := os.WriteFile(filepath.Join(dir, "flows.json"), data, 0o644); err != nil {
		t.Fatalf("write flows.json: %v", err)
	}
	eng := raceEngine(dir, "req-redeem", true)
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason == "" {
		t.Fatalf("NotRunReason empty — a request outside any flow must be refused")
	}
	if fx.hits.Load() != 0 {
		t.Fatalf("fixture received %d POSTs, want 0", fx.hits.Load())
	}
}

// TestEnginePaymentNeedsAllowList: a payment-looking path
// without --allow-list is refused with zero sends; with an
// allow-list naming the request id it runs.
func TestEnginePaymentNeedsAllowList(t *testing.T) {
	fx := &redeemFixture{burst: 10}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-pay": "/pay/redeem"})
	eng := raceEngine(dir, "req-pay", true)
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason == "" {
		t.Fatalf("NotRunReason empty — a payment operation without an allow-list must be refused")
	}
	if fx.hits.Load() != 0 {
		t.Fatalf("fixture received %d POSTs, want 0", fx.hits.Load())
	}
	// Now with an allow-list naming the request id: it runs.
	allowPath := filepath.Join(dir, "allow.txt")
	if err := os.WriteFile(allowPath, []byte("# payment operations allowed to race\nreq-pay\n"), 0o644); err != nil {
		t.Fatalf("write allow-list: %v", err)
	}
	eng.AllowList = allowPath
	sum, err = eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run with allow-list: %v", err)
	}
	if sum.NotRunReason != "" {
		t.Fatalf("NotRunReason = %q with an allow-list, want empty", sum.NotRunReason)
	}
	// Single-use coupon: round 1 wins, rounds 2–3
	// inconclusive (see TestEngineVulnerableRedeemRaceWon).
	if sum.RaceWon != 1 {
		t.Fatalf("RaceWon = %d with an allow-list, want 1", sum.RaceWon)
	}
}

// TestEngineMissingSessionRefuses: an auth-required request
// with no session file is refused with zero sends — a
// session is never faked.
func TestEngineMissingSessionRefuses(t *testing.T) {
	fx := &redeemFixture{}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, true, map[string]string{"req-redeem": "/redeem"})
	eng := raceEngine(dir, "req-redeem", true)
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason == "" {
		t.Fatalf("NotRunReason empty — a missing session must be refused")
	}
	if fx.hits.Load() != 0 {
		t.Fatalf("fixture received %d POSTs, want 0", fx.hits.Load())
	}
}

// TestEngineAuthSessionRuns: with a 0600 session file the
// auth-required request runs, and the fixture sees the
// session cookie on the burst requests.
func TestEngineAuthSessionRuns(t *testing.T) {
	fx := &redeemFixture{burst: 10}
	// Wrap the fixture to record whether the session
	// cookie arrived.
	wrapped := &cookieRecordingServer{fx: fx}
	srv := httptest.NewServer(wrapped)
	defer srv.Close()
	dir := raceRunDir(t, srv.URL, true, map[string]string{"req-redeem": "/redeem"})
	raceSessionFile(t, dir)
	eng := raceEngine(dir, "req-redeem", true)
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason != "" {
		t.Fatalf("NotRunReason = %q, want empty", sum.NotRunReason)
	}
	if wrapped.cookieHits.Load() == 0 {
		t.Fatalf("no burst request carried the session cookie — the session was not swapped in")
	}
	// Single-use coupon: round 1 wins, rounds 2–3
	// inconclusive (see TestEngineVulnerableRedeemRaceWon).
	if sum.RaceWon != 1 {
		t.Fatalf("RaceWon = %d, want 1", sum.RaceWon)
	}
}

// cookieRecordingServer wraps a redeemFixture and counts
// requests that carry the session cookie.
type cookieRecordingServer struct {
	fx         *redeemFixture
	cookieHits atomic.Int64
}

func (c *cookieRecordingServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Cookie"), "session=sess-a") {
		c.cookieHits.Add(1)
	}
	c.fx.ServeHTTP(w, r)
}

// TestEngineTOCTOUDifferentRequests: a register+confirm
// pair (2 different requests) against the same counter
// fixture → race-won. The pair is the TOCTOU mode's reason
// to exist; the 2-request minimum is the documented
// deviation from a flat 5–20 reading.
//
// Rounds = 1 here, deliberately: the fixture models a
// single-use coupon — once the effect has applied, later
// rounds see pre == post (applied 0 → inconclusive, NOT
// race-lost). A multi-round TOCTOU run needs a fresh
// redeemable per round (a new order/coupon each round),
// which is a live-target property, not a test-fixture one.
func TestEngineTOCTOUDifferentRequests(t *testing.T) {
	fx := &redeemFixture{burst: 2}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	// Both steps hit /redeem (the same flawed endpoint
	// under two request ids — the shape of a two-step
	// TOCTOU pair). The run dir holds two recorded
	// requests with different ids but the same path.
	dir := raceRunDir(t, srv.URL, false, map[string]string{"req-step1": "/redeem", "req-step2": "/redeem"})
	eng := raceEngine(dir, "", true)
	eng.RequestIDs = []string{"req-step1", "req-step2"}
	eng.Rounds = 1
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason != "" {
		t.Fatalf("NotRunReason = %q, want empty", sum.NotRunReason)
	}
	if sum.Mode != "different" {
		t.Fatalf("mode = %q, want different", sum.Mode)
	}
	if sum.RaceWon != 1 {
		t.Fatalf("RaceWon = %d, want 1 (2 requests in one round, each applies once)", sum.RaceWon)
	}
	if sum.TotalSent != 2 {
		t.Fatalf("sent %d, want 2 (2 requests x 1 round)", sum.TotalSent)
	}
}

// TestEngineRedactedBodyRefuses: a recorded request whose
// body still carries a [REDACTED:...] placeholder is
// refused with zero sends — a placeholder must never reach
// the wire.
func TestEngineRedactedBodyRefuses(t *testing.T) {
	fx := &redeemFixture{}
	srv := httptest.NewServer(fx)
	defer srv.Close()
	dir := t.TempDir()
	rec := intercept.RecordedRequest{
		ID:      "req-redacted",
		Method:  "POST",
		URL:     srv.URL + "/redeem",
		Host:    "127.0.0.1",
		Path:    "/redeem",
		Headers: map[string]string{"Content-Type": "application/json"},
		BodyRaw: `{"coupon":"[REDACTED:secret]"}`,
	}
	data, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), append(data, '\n'), 0o644); err != nil {
		t.Fatalf("write requests.jsonl: %v", err)
	}
	flows := []flow.Flow{{FlowID: "flow-1", Steps: []flow.Step{{RequestID: "req-redacted", Method: "POST", Path: "/redeem"}}}}
	fdata, _ := json.Marshal(flows)
	if err := os.WriteFile(filepath.Join(dir, "flows.json"), fdata, 0o644); err != nil {
		t.Fatalf("write flows.json: %v", err)
	}
	eng := raceEngine(dir, "req-redacted", true)
	eng.State.URL = srv.URL + "/state"
	sum, err := eng.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.NotRunReason == "" {
		t.Fatalf("NotRunReason empty — a redacted body must be refused")
	}
	if fx.hits.Load() != 0 {
		t.Fatalf("fixture received %d POSTs, want 0", fx.hits.Load())
	}
}
