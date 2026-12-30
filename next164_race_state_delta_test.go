package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/planner"
	"shikari/core/race"
)

func sdRec(endpoint, op string, pre, post, applied float64, verdict string) race.RaceRecord {
	return race.RaceRecord{
		Operation: op, Endpoint: endpoint, StateField: "redeemed",
		StateMode: "count", Mode: "identical", Burst: 5, Sent: 5,
		PreState:  &race.StateValue{Value: pre, OK: true},
		PostState: &race.StateValue{Value: post, OK: true},
		Applied:   applied, Verdict: verdict,
		Results: []race.BurstResult{{Status: 200}, {Status: 200}},
	}
}

// NEXT164 pul: core/race state-delta -> race cell -> planner
// race hypothesis. Jeet state se, status se nahi; jhootha
// verdict string / mismatch / unreadable state jeet nahi
// banta; variance-clean akela falsify nahi karta.
func TestNext164RaceStateDeltaPul(t *testing.T) {
	records := []race.RaceRecord{
		// Coupon: 1 won (applied 3) + 1 lost control round.
		sdRec("https://example.test/api/coupon/redeem?x=secret", "req-1", 0, 3, 3, "race-won"),
		sdRec("https://example.test/api/coupon/redeem", "req-1", 3, 4, 1, "race-lost"),
		// Order: saare lost = invariant held.
		sdRec("https://example.test/api/order", "req-2", 10, 11, 1, "race-lost"),
		sdRec("https://example.test/api/order", "req-2", 11, 12, 1, "race-lost"),
		// Wallet: verdict string race-won par state applied 1
		// mismatch — jeet nahi, inconclusive.
		sdRec("https://example.test/api/wallet", "req-3", 5, 6, 3, "race-won"),
		// Endpoint-bina purana record: skip named.
		sdRec("", "req-old", 0, 5, 5, "race-won"),
	}
	cells, skipped := raceStateDeltaCells(records)
	if skipped != 1 || len(cells) != 3 {
		t.Fatalf("want 3 distinct cells skip 1, got %d skip %d: %+v", len(cells), skipped, cells)
	}
	byEndpoint := map[string]core.CellRecord{}
	for _, c := range cells {
		if ok, why := core.ValidCellRecord(c); !ok {
			t.Fatalf("invalid cell %s: %+v", why, c)
		}
		if c.Class != "race" || c.Method != "state-delta" || c.Runner != "core-race" {
			t.Fatalf("cell identity galat: %+v", c)
		}
		if strings.Contains(c.Endpoint, "?") || strings.Contains(c.Endpoint, "secret") {
			t.Fatalf("query leak: %q", c.Endpoint)
		}
		byEndpoint[c.Endpoint] = c
	}
	coupon := byEndpoint["https://example.test/api/coupon/redeem"]
	if coupon.Verdict != core.CellCandidate || !coupon.ControlOK || coupon.Probes != 10 ||
		!strings.Contains(coupon.Signal, "applied 3") ||
		!strings.Contains(coupon.Signal, "candidate hai confirmed nahi") {
		t.Fatalf("coupon candidate galat: %+v", coupon)
	}
	order := byEndpoint["https://example.test/api/order"]
	if order.Verdict != core.CellProvenClean || !order.ControlOK ||
		!strings.Contains(order.Signal, "invariant held") {
		t.Fatalf("order clean galat: %+v", order)
	}
	wallet := byEndpoint["https://example.test/api/wallet"]
	if wallet.Verdict != core.CellDegraded || wallet.ControlOK {
		t.Fatalf("mismatch jeet ban gaya: %+v", wallet)
	}
	// Debit mode: pre-post applied.
	debit := sdRec("https://example.test/api/balance", "req-4", 100, 97, 3, "race-won")
	debit.StateMode = "debit"
	if got := raceRoundClass(debit); got != "won" {
		t.Fatalf("debit class want won got %s", got)
	}
	// Unreadable state: inconclusive, verdict string kuch bhi ho.
	bad := sdRec("https://example.test/api/x", "req-5", 0, 9, 9, "race-won")
	bad.PostState.OK = false
	if got := raceRoundClass(bad); got != "inconclusive" {
		t.Fatalf("unreadable class want inconclusive got %s", got)
	}

	// Hypothesis closure: state-delta clean falsify kare,
	// state-delta candidate still-open rakhe, variance-clean
	// akela falsify NA kare (benign control).
	mkHyp := func(id, endpoint string) planner.Hypothesis {
		return planner.Hypothesis{ID: id, Endpoint: endpoint,
			Class: planner.ClassRace, PayoffRank: planner.PayoffRace,
			Engine: planner.EngineR5, Status: planner.StatusOpen}
	}
	hyps := []planner.Hypothesis{
		mkHyp("h-order", "POST /api/order"),
		mkHyp("h-coupon", "POST /api/coupon/redeem"),
		mkHyp("h-var", "POST /api/variance-only"),
	}
	varCells := []core.CellRecord{{
		Endpoint: "https://example.test/api/variance-only", Class: "race",
		Method: "last-byte-variance", Runner: "h08-race",
		Verdict: core.CellProvenClean, Probes: 5, ControlOK: true,
		Signal: "no variance; state invariant NOT tested by this method",
	}}
	falsified, open := closeHypothesesFromCells(hyps, append(cells, varCells...))
	if falsified != 1 || open != 2 {
		t.Fatalf("want falsified 1 open 2, got %d/%d (%+v)", falsified, open, hyps)
	}
	if hyps[0].Status != planner.StatusFalsified ||
		!strings.Contains(hyps[0].CloseReason, "state-delta") {
		t.Fatalf("order hyp falsify nahi: %+v", hyps[0])
	}
	if hyps[1].Status != planner.StatusOpen ||
		!strings.Contains(hyps[1].CloseReason, "state-delta candidate 1") {
		t.Fatalf("coupon hyp still-open nahi: %+v", hyps[1])
	}
	if hyps[2].Status != planner.StatusOpen ||
		!strings.Contains(hyps[2].CloseReason, "variance-clean invariant saboot nahi") {
		t.Fatalf("variance-clean falsify kar gaya: %+v", hyps[2])
	}

	// Ledger pul: races.jsonl -> cells.jsonl, duplicate
	// dobara file 0, hunt emit bhi duplicate 0.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "race"), 0o755); err != nil {
		t.Fatal(err)
	}
	races := `{"operation":"req-1","endpoint":"https://example.test/api/coupon/redeem","state_field":"redeemed","state_mode":"count","mode":"identical","round":1,"burst":5,"pre_state":{"value":0,"ok":true},"post_state":{"value":3,"ok":true},"applied":3,"results":[{"status":200}],"verdict":"race-won","authorised":5,"sent":5,"start_spread_p95_ms":1}
{"operation":"req-old","mode":"identical","round":1,"burst":5,"pre_state":{"value":0,"ok":true},"post_state":{"value":5,"ok":true},"applied":5,"results":[],"verdict":"race-won","authorised":5,"sent":5,"start_spread_p95_ms":1}
`
	if err := os.WriteFile(filepath.Join(dir, "race", "races.jsonl"), []byte(races), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, skip, err := fileRaceStateDeltaCells(dir); err != nil || n != 1 || skip != 1 {
		t.Fatalf("file want n=1 skip=1, got n=%d skip=%d err=%v", n, skip, err)
	}
	if n, _, err := fileRaceStateDeltaCells(dir); err != nil || n != 0 {
		t.Fatalf("duplicate file want 0, got n=%d err=%v", n, err)
	}
	var emitted []core.CellRecord
	n, recs, skip, err := emitRaceStateDeltaCells(dir, func(c core.CellRecord) { emitted = append(emitted, c) })
	if err != nil || n != 0 || recs != 2 || skip != 1 || len(emitted) != 0 {
		t.Fatalf("hunt emit duplicate: n=%d recs=%d skip=%d err=%v", n, recs, skip, err)
	}
	ledger, verify, corrupt, err := core.ReadCellLedger(dir)
	if err != nil || len(ledger) != 1 || !verify.OK || corrupt != 0 ||
		ledger[0].Verdict != core.CellCandidate || ledger[0].Method != "state-delta" {
		t.Fatalf("ledger galat: %+v verify=%+v corrupt=%d err=%v", ledger, verify, corrupt, err)
	}
	// Bina races.jsonl: 0, error nahi (named gap caller par).
	if n, recs, _, err := emitRaceStateDeltaCells(t.TempDir(), func(core.CellRecord) {}); err != nil || n != 0 || recs != 0 {
		t.Fatalf("missing races want 0/0/nil, got %d/%d/%v", n, recs, err)
	}
}
