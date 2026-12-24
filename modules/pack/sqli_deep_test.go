package pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Plan/88 SQLi deep runner tests (pure functions).

func TestCollectSQLIDeepPoints(t *testing.T) {
	inv := discovery.Inventory{
		Endpoints: []discovery.Endpoint{
			{
				URL:    "http://127.0.0.1:18080/api/search?q=x&id=1",
				Params: []string{"q", "id"},
			},
			{
				URL: "http://127.0.0.1:18080/login",
				Forms: []discovery.Form{
					{Action: "/login", Method: "POST", Inputs: []string{"username", "password"}},
				},
			},
			{
				URL:        "http://127.0.0.1:18080/api/items",
				JSONFields: []string{"filter", "sort"},
			},
		},
	}
	points, skips := CollectSQLIDeepPoints(inv, "")
	if len(points) != 15 {
		t.Fatalf("expected 15 points, got %d: %+v", len(points), points)
	}
	kinds := map[string]int{}
	for _, p := range points {
		kinds[p.kind]++
	}
	if kinds["query"] != 2 || kinds["post-form"] != 2 || kinds["post-json"] != 2 || kinds["header"] != 9 || kinds["cookie"] != 0 {
		t.Errorf("kinds = %v, want query 2, post-form 2, post-json 2, header 9, cookie 0", kinds)
	}
	if len(skips) != 1 || !strings.Contains(skips[0], "no session cookie") {
		t.Errorf("want the no-session-cookie skip, got %v", skips)
	}
	// With a session cookie: one cookie point per cookie name,
	// per endpoint (2 cookies x 3 endpoints = 6).
	points2, skips2 := CollectSQLIDeepPoints(inv, "lang=en; session=abc123")
	if len(points2) != 21 {
		t.Fatalf("expected 21 points with a session cookie, got %d", len(points2))
	}
	kinds2 := map[string]int{}
	for _, p := range points2 {
		kinds2[p.kind]++
	}
	if kinds2["cookie"] != 6 {
		t.Errorf("cookie points = %d, want 6", kinds2["cookie"])
	}
	if len(skips2) != 0 {
		t.Errorf("want no skips with a session cookie, got %v", skips2)
	}
}

func TestSQLIBodySimilar(t *testing.T) {
	base := &core.Result{Status: 200, BodyLength: 1000}
	same := &core.Result{Status: 200, BodyLength: 1050} // within 15%
	diff := &core.Result{Status: 200, BodyLength: 500}  // 50% off
	errStatus := &core.Result{Status: 500, BodyLength: 1000}
	if !sqliBodySimilar(base, same) {
		t.Errorf("same-length bodies should be similar")
	}
	if sqliBodySimilar(base, diff) {
		t.Errorf("50%% different body length should not be similar")
	}
	if sqliBodySimilar(base, errStatus) {
		t.Errorf("different status should not be similar")
	}
	if sqliBodySimilar(nil, base) {
		t.Errorf("nil should not be similar")
	}
}

// Plan/89 v2: the UNION method. /sql-union is quote-filtered, so
// error + boolean miss; the runner must find the 3-column count
// via ORDER BY and return the marker via UNION SELECT. The
// reconfirm must reproduce the count and the marker.
func TestRunSQLIDeepUnion(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/sql-union", URL: srv.URL + "/sql-union", Params: []string{"id"}},
	}}
	cands, stats, skips := RunSQLIDeep(c, inv, scope, true, "lang=en")
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	var unionCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "inj_sqli" && strings.Contains(cd.Proof, "scenario=union") {
			unionCd = cd
		}
	}
	if unionCd.Module == "" {
		t.Fatalf("want an inj_sqli UNION candidate for /sql-union, got %+v (stats %+v)", cands, stats)
	}
	if !strings.Contains(unionCd.Proof, "columns=3") {
		t.Errorf("want columns=3 in the UNION proof, got %q", unionCd.Proof)
	}
	if ok, reason := ReconfirmSQLIDeep(c, unionCd); !ok {
		t.Fatalf("want the /sql-union UNION candidate to re-confirm, got %s: %+v", reason, unionCd)
	}
}

// Plan/89 v2.1: LIKE-context boolean. /sql-like swallows errors,
// so error + equality-boolean miss; the LIKE pair must fire
// (TRUE returns all rows, FALSE none), and the reconfirm must
// reproduce the TRUE-vs-FALSE contrast.
func TestRunSQLIDeepLikeBoolean(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/sql-like", URL: srv.URL + "/sql-like", Params: []string{"q"}},
	}}
	cands, _, skips := RunSQLIDeep(c, inv, scope, true, "lang=en")
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	var likeCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "inj_sqli" && strings.Contains(cd.Proof, "scenario=boolean") {
			likeCd = cd
		}
	}
	if likeCd.Module == "" {
		t.Fatalf("want an inj_sqli LIKE boolean candidate for /sql-like, got %+v", cands)
	}
	if ok, reason := ReconfirmSQLIDeep(c, likeCd); !ok {
		t.Fatalf("want the /sql-like boolean candidate to re-confirm, got %s: %+v", reason, likeCd)
	}
}

// Plan/89 v2.1: differential ORDER BY. /sql-diff neutralises the
// LIKE pair, so boolean misses; the runner must find the
// 3-column count by comparing consecutive ORDER BY responses
// (no error signature anywhere), then return the marker via
// UNION SELECT. The reconfirm must reproduce the count the
// same differential way.
func TestRunSQLIDeepDiffUnion(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/sql-diff", URL: srv.URL + "/sql-diff", Params: []string{"q"}},
	}}
	cands, stats, skips := RunSQLIDeep(c, inv, scope, true, "lang=en")
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	var unionCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "inj_sqli" && strings.Contains(cd.Proof, "scenario=union") {
			unionCd = cd
		}
	}
	if unionCd.Module == "" {
		t.Fatalf("want an inj_sqli UNION candidate for /sql-diff, got %+v (stats %+v)", cands, stats)
	}
	if !strings.Contains(unionCd.Proof, "columns=3") {
		t.Errorf("want columns=3 in the UNION proof, got %q", unionCd.Proof)
	}
	if ok, reason := ReconfirmSQLIDeep(c, unionCd); !ok {
		t.Fatalf("want the /sql-diff UNION candidate to re-confirm, got %s: %+v", reason, unionCd)
	}
}

// Resilience Phase B: the WAF-bypass pilot. /sql-waf 403s a
// bare-quote probe; the runner must retry with the
// double-encode bypass, confirm the error via it, record
// encoding=double-encode in the proof, and the reconfirm
// must reproduce it (a bypassed 200 is NOT auto-confirmed —
// it still goes through the normal reconfirmation).
func TestRunSQLIDeepWAFBypass(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/sql-waf", URL: srv.URL + "/sql-waf", Params: []string{"id"}},
	}}
	cands, stats, skips := RunSQLIDeep(c, inv, scope, true, "lang=en")
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	var errCd core.Candidate
	for _, cd := range cands {
		if cd.Module == "inj_sqli" && strings.Contains(cd.Proof, "scenario=error") {
			errCd = cd
		}
	}
	if errCd.Module == "" {
		t.Fatalf("want an inj_sqli error candidate for /sql-waf (via the bypass), got %+v (stats %+v)", cands, stats)
	}
	if !strings.Contains(errCd.Proof, "encoding=double-encode") {
		t.Errorf("want encoding=double-encode in the proof, got %q", errCd.Proof)
	}
	if stats.WAFAttempts < 1 {
		t.Errorf("WAFAttempts = %d, want >= 1 (the plain probe was blocked)", stats.WAFAttempts)
	}
	if stats.WAFWorked < 1 {
		t.Errorf("WAFWorked = %d, want >= 1 (the bypass got a 200)", stats.WAFWorked)
	}
	if ok, reason := ReconfirmSQLIDeep(c, errCd); !ok {
		t.Fatalf("want the /sql-waf error candidate to re-confirm (via the replayed encoding), got %s: %+v", reason, errCd)
	}
}

// Resilience Phase B: the boolean false-positive guard.
// /sql-waf-bool 403s the FALSE condition and no bypass
// variant gets through (the WAF fully normalises encodings),
// so the boolean method must NOT confirm — a FALSE that
// "differs" only because the WAF 403'd it is not a hit.
func TestRunSQLIDeepWAFBlockedBooleanNoHit(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/sql-waf-bool", URL: srv.URL + "/sql-waf-bool", Params: []string{"id"}},
	}}
	cands, stats, _ := RunSQLIDeep(c, inv, scope, true, "")
	for _, cd := range cands {
		if cd.Module == "inj_sqli" {
			t.Errorf("want NO inj_sqli candidate for /sql-waf-bool (the FALSE was WAF-blocked, not evaluated), got %+v (stats %+v)", cd, stats)
		}
	}
	if stats.WAFAttempts < 1 {
		t.Errorf("WAFAttempts = %d, want >= 1 (the FALSE probe was blocked and retried)", stats.WAFAttempts)
	}
}

// Defect (f), fix 2026-12-03: sqli-deep lost its own partial work
// on the 10m watchdog timeout (r8: 0 points / 0 probes / 0
// candidates, 0 inj_sqli lines in candidates-partial.jsonl)
// because the runner only returns candidates in memory and
// watchedDeep discards them on timeout. The runner must sink
// each candidate to opts.OnDeepCandidate the moment it is found,
// so the hunt's per-runner partial file + merge recovers them.
func TestRunSQLIDeepOptsCallsOnDeepCandidate(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/sql-union", URL: srv.URL + "/sql-union", Params: []string{"id"}},
	}}
	var sunk []core.Candidate
	opts := core.RunOptions{OnDeepCandidate: func(cd core.Candidate) { sunk = append(sunk, cd) }}
	cands, _, skips := RunSQLIDeepOpts(c, inv, scope, true, "lang=en", opts)
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	// The sink must see exactly the candidates the runner
	// returns, in the same order — every candidate, as found.
	if len(sunk) != len(cands) {
		t.Fatalf("sink saw %d candidate(s), runner returned %d", len(sunk), len(cands))
	}
	for i := range cands {
		if sunk[i].ID != cands[i].ID {
			t.Fatalf("sink[%d].ID = %s, want %s", i, sunk[i].ID, cands[i].ID)
		}
	}
	found := false
	for _, cd := range sunk {
		if strings.Contains(cd.Proof, "scenario=union") {
			found = true
		}
	}
	if !found {
		t.Fatalf("want the UNION candidate in the sink, got %+v", sunk)
	}
}
