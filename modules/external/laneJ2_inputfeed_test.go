package external

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestLaneJ2ShapeDiverse(t *testing.T) {
	urls := []string{
		"https://h.test/a?q=1", "https://h.test/a?q=2",
		"https://h.test/b?id=1", "https://h.test/a?q=3&x=1",
		"https://h.test/c?s=1",
	}
	got := laneJ2ShapeDiverse(urls, 3)
	want := []string{urls[0], urls[2], urls[3]}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("shape-diverse = %v, want %v", got, want)
	}
}

// Lane J2 dalfox pool: the reflecting shape sits at inventory
// position 7, past the old 5-URL pre-flight pool. With the
// widened pool dalfox must reach it (local server, benign
// marker reflection only; dalfox binary may be absent in CI --
// then the skip must name the binary, never no-reflecting).
func TestLaneJ2DalfoxPoolReachesLaterShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/reflect" {
			_, _ = w.Write([]byte("q=" + r.URL.Query().Get("q")))
			return
		}
		_, _ = w.Write([]byte("benign"))
	}))
	defer srv.Close()
	var eps []discovery.Endpoint
	for i := 0; i < 6; i++ {
		eps = append(eps, discovery.Endpoint{
			URL: fmt.Sprintf("%s/p%d?q=1", srv.URL, i), Path: fmt.Sprintf("/p%d", i),
			Params: []string{"q"},
		})
	}
	eps = append(eps, discovery.Endpoint{
		URL: srv.URL + "/reflect?q=1", Path: "/reflect", Params: []string{"q"},
	})
	inv := discovery.Inventory{Endpoints: eps}
	// Pre-flight pool proof without the dalfox binary: the
	// reflecting params helper must find the raw reflection.
	params, reachable := dalfoxReflectingParams(srv.URL+"/reflect?q=1", "")
	if !reachable || len(params) != 1 || params[0] != "q" {
		t.Fatalf("reflecting pre-flight = %v reachable=%v", params, reachable)
	}
	pool := laneJ2DalfoxPool(inv, maxDalfoxPreflightURLs)
	if len(pool) != 7 || !strings.Contains(pool[6], "/reflect") {
		t.Fatalf("pre-flight pool = %v, want 7 shapes incl /reflect last", pool)
	}
	_, skip, err := RunDalfox(inv, true, "", nil)
	if err != nil {
		t.Fatalf("RunDalfox err = %v skip=%q", err, skip)
	}
	if strings.Contains(skip, "no raw-reflecting") {
		t.Fatalf("dalfox pool starved: %q", skip)
	}
	t.Logf("dalfox verdict skip=%q (empty = scanned the reflecting shape)", skip)
	// x8-merged params: URL without query, Params beyond the
	// first must all reach the pool query.
	inv2 := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/hidden", Path: "/hidden", Params: []string{"a", "b", "c"}},
	}}
	pool2 := laneJ2DalfoxPool(inv2, 25)
	if len(pool2) != 1 || !strings.Contains(pool2[0], "a=shikari") ||
		!strings.Contains(pool2[0], "b=shikari") || !strings.Contains(pool2[0], "c=shikari") {
		t.Fatalf("x8-merged pool = %v, want all params in query", pool2)
	}
}

// Lane J2 kxss/nosqli journal truth: no-candidate confirmers
// return a named skip (journaled via journalSkipNote inside),
// never an empty string the registry must guess at.
func TestLaneJ2ConfirmerNoCandidateNamed(t *testing.T) {
	if _, skip := ConfirmXSSWithKXSS(nil, true); !strings.Contains(skip, "no h16_payload candidates") {
		t.Fatalf("kxss no-candidate skip = %q", skip)
	}
	stats, skips := ConfirmNoSQLWithNosqli(nil, nil, nil, true, t.TempDir(), nil)
	if stats.Checked != 0 || len(skips) == 0 || !strings.Contains(skips[0], "no inj_nosql candidates") {
		t.Fatalf("nosqli no-candidate stats=%+v skips=%v", stats, skips)
	}
}
