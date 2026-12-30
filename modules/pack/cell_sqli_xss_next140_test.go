package pack

// NEXT140(a) lab proof: sqli-deep + xss-deep cell emission.
// Ek cell per owned point, denominator == Collect*DeepPoints,
// partial coverage kabhi proven-clean nahi, gate-deny par gated
// sub-probe ran 0 (twin counter), DOM cell emit 0 (named seema).
// Seeded lab proof only; confirmed real 0, payable 0 alag.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/core/gate"
	"shikari/discovery"
)

func next140Scope() *core.Scope {
	return &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 1000}
}

// next140Twin: /clean stable no-reflection, /sqli quote par DB
// error signature (baseline me nahi), /reflect q verbatim HTML
// text me. Teeno GET query point.
func next140Twin(t *testing.T) (*httptest.Server, discovery.Inventory) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>clean search results page for shoppers</body></html>"))
	})
	mux.HandleFunc("/sqli", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			_, _ = w.Write([]byte("<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</body></html>"))
			return
		}
		_, _ = w.Write([]byte("<html><body>product listing page with items</body></html>"))
	})
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>results for " + r.URL.Query().Get("q") + "</body></html>"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/clean", URL: srv.URL + "/clean", Params: []string{"q"}},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/sqli", URL: srv.URL + "/sqli", Params: []string{"id"}},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/reflect", URL: srv.URL + "/reflect", Params: []string{"q"}},
	}}
	return srv, inv
}

func next140CellsByClass(cells []core.CellRecord, class string) []core.CellRecord {
	var out []core.CellRecord
	for _, c := range cells {
		if c.Class == class {
			out = append(out, c)
		}
	}
	return out
}

func next140AssertDenominator(t *testing.T, cells []core.CellRecord, class string, wantPoints int) []core.CellRecord {
	t.Helper()
	raw := next140CellsByClass(cells, class)
	folded := core.FoldCells(raw)
	if len(folded) != wantPoints {
		t.Fatalf("%s folded cells=%d want owned points=%d (raw=%d cells=%+v)", class, len(folded), wantPoints, len(raw), raw)
	}
	if len(raw) != wantPoints {
		t.Fatalf("%s raw cells=%d want exactly one per owned point=%d (duplicate/gayab)", class, len(raw), wantPoints)
	}
	if err := core.AssertCellAccounting(raw); err != nil {
		t.Fatalf("%s cell accounting: %v", class, err)
	}
	sum := core.SummarizeCells(raw)
	if sum.Total != sum.Candidate+sum.ProvenClean+sum.NotTested+sum.Degraded {
		t.Fatalf("%s sum nahi judta: %+v", class, sum)
	}
	if sum.EmptyReason != 0 {
		t.Fatalf("%s empty-reason cells=%d", class, sum.EmptyReason)
	}
	for _, c := range folded {
		switch c.Verdict {
		case core.CellProvenClean:
			if !c.ControlOK || c.Probes <= 0 {
				t.Fatalf("%s proven-clean bina control/probes: %+v", class, c)
			}
		case core.CellCandidate:
			if c.Method == "" || c.Signal == "" {
				t.Fatalf("%s candidate bina method/signal: %+v", class, c)
			}
		case core.CellNotTested, core.CellDegraded:
			if strings.TrimSpace(c.Reason) == "" {
				t.Fatalf("%s %s bina wajah: %+v", class, c.Verdict, c)
			}
		default:
			t.Fatalf("%s unknown verdict: %+v", class, c)
		}
	}
	return folded
}

func next140FindCell(cells []core.CellRecord, pathSuffix, param, kind string) *core.CellRecord {
	for i := range cells {
		if strings.HasSuffix(cells[i].Endpoint, pathSuffix) && cells[i].Param == param && cells[i].ParamKind == kind {
			return &cells[i]
		}
	}
	return nil
}

func TestNext140SQLIXSSCellsEmittedCounted(t *testing.T) {
	_, inv := next140Twin(t)
	scope := next140Scope()
	c := core.NewClient(scope)
	col := &cellCollector{}
	opts := core.RunOptions{OnCell: col.sink}

	sqliPoints, _ := CollectSQLIDeepPoints(inv, "")
	xssPoints, _ := CollectXSSDeepPoints(inv, "")
	_, sqliStats, _ := RunSQLIDeepOpts(c, inv, scope, true, "", opts)
	_, xssStats, _ := RunXSSDeepOpts(c, inv, scope, true, "", opts)

	sqliCells := next140AssertDenominator(t, col.cells, "sqli", len(sqliPoints))
	xssCells := next140AssertDenominator(t, col.cells, "xss", len(xssPoints))

	// Seeded candidate exactly 1 per class; clean point proven-clean.
	sqliCand, xssCand := 0, 0
	sqliProbes, xssProbes := 0, 0
	for _, cell := range sqliCells {
		sqliProbes += cell.Probes
		if cell.Verdict == core.CellCandidate {
			sqliCand++
			if !strings.HasSuffix(cell.Endpoint, "/sqli") || cell.Param != "id" || !strings.Contains(cell.Method, "error") {
				t.Fatalf("sqli candidate cell galat jagah/method: %+v", cell)
			}
		}
	}
	for _, cell := range xssCells {
		xssProbes += cell.Probes
		if cell.Verdict == core.CellCandidate {
			xssCand++
			if !strings.HasSuffix(cell.Endpoint, "/reflect") || cell.Param != "q" || !strings.Contains(cell.Method, "reflected") {
				t.Fatalf("xss candidate cell galat jagah/method: %+v", cell)
			}
		}
		// DOM cell emit 0: har xss cell owned point ka hai, dom method nahi.
		if strings.Contains(cell.Method, "dom") {
			t.Fatalf("DOM cell emit hua (named seema tooti): %+v", cell)
		}
	}
	if sqliCand != 1 || xssCand != 1 {
		t.Fatalf("candidate cells sqli=%d xss=%d want 1/1", sqliCand, xssCand)
	}
	cleanSQLI := next140FindCell(sqliCells, "/clean", "q", "query")
	if cleanSQLI == nil || cleanSQLI.Verdict != core.CellProvenClean {
		t.Fatalf("sqli /clean q proven-clean nahi: %+v", cleanSQLI)
	}
	for _, m := range []string{"error", "boolean", "boolean-like", "union", "time"} {
		if !strings.Contains(cleanSQLI.Method, m) {
			t.Fatalf("sqli clean method %q me %s gayab (completeness jhooth): %+v", cleanSQLI.Method, m, cleanSQLI)
		}
	}
	cleanXSS := next140FindCell(xssCells, "/clean", "q", "query")
	if cleanXSS == nil || cleanXSS.Verdict != core.CellProvenClean || cleanXSS.Method != "reflect" {
		t.Fatalf("xss /clean q reflect proven-clean nahi: %+v", cleanXSS)
	}
	// Volume invariant: cell probes == runner stats probes, cap wahi.
	if sqliProbes != sqliStats.Probes || xssProbes != xssStats.Probes {
		t.Fatalf("cell probes sqli=%d/%d xss=%d/%d stats se nahi milte", sqliProbes, sqliStats.Probes, xssProbes, xssStats.Probes)
	}
	if SQLIDeepCap != 1200 || XSSDeepCap != 600 {
		t.Fatalf("cap badla: sqli=%d xss=%d", SQLIDeepCap, XSSDeepCap)
	}
	t.Logf("sqli cells=%d candidate=%d probes=%d; xss cells=%d candidate=%d probes=%d",
		len(sqliCells), sqliCand, sqliProbes, len(xssCells), xssCand, xssProbes)
}

func TestNext140SQLICapPartialNeverProvenClean(t *testing.T) {
	_, inv := next140Twin(t)
	inv.Endpoints = inv.Endpoints[:1] // /clean q + 3 header = 4 point
	scope := next140Scope()
	c := core.NewClient(scope)
	col := &cellCollector{}
	points, _ := CollectSQLIDeepPoints(inv, "")
	// Lease 5: error 3 + boolean pair 1 (2) = cap beech-method.
	_, stats, _ := RunSQLIDeepOpts(c, inv, scope, true, "",
		core.RunOptions{OnCell: col.sink, BudgetLease: 5})
	cells := next140AssertDenominator(t, col.cells, "sqli", len(points))
	if !stats.Capped {
		t.Fatalf("stats.Capped false, lease 5 par cap lagna chahiye tha")
	}
	sum := core.SummarizeCells(cells)
	if sum.ProvenClean != 0 || sum.Candidate != 0 {
		t.Fatalf("cap partial par proven-clean/candidate jhooth: %+v cells=%+v", sum, cells)
	}
	first := next140FindCell(cells, "/clean", "q", "query")
	if first == nil || first.Verdict != core.CellDegraded || !strings.Contains(first.Reason, "incomplete") {
		t.Fatalf("beech-cap point degraded incomplete nahi: %+v", first)
	}
	notTested := 0
	for _, cell := range cells {
		if cell.Verdict == core.CellNotTested {
			notTested++
			if !strings.Contains(cell.Reason, "budget-cap") {
				t.Fatalf("remaining wajah budget-cap named nahi: %+v", cell)
			}
		}
	}
	if notTested != len(points)-1 {
		t.Fatalf("remaining not-tested=%d want %d", notTested, len(points)-1)
	}
}

func TestNext140XSSCapRemainingNotTested(t *testing.T) {
	_, inv := next140Twin(t)
	inv.Endpoints = inv.Endpoints[:1]
	scope := next140Scope()
	c := core.NewClient(scope)
	col := &cellCollector{}
	points, _ := CollectXSSDeepPoints(inv, "")
	_, stats, skips := RunXSSDeepOpts(c, inv, scope, true, "",
		core.RunOptions{OnCell: col.sink, BudgetLease: 2})
	cells := next140AssertDenominator(t, col.cells, "xss", len(points))
	if !stats.Capped {
		t.Fatalf("stats.Capped false")
	}
	sum := core.SummarizeCells(cells)
	if sum.ProvenClean != 2 || sum.NotTested != len(points)-2 || sum.Candidate != 0 {
		t.Fatalf("xss cap hisaab galat: %+v cells=%+v", sum, cells)
	}
	for _, cell := range cells {
		if cell.Verdict == core.CellNotTested && !strings.Contains(cell.Reason, "budget-cap") {
			t.Fatalf("remaining wajah budget-cap named nahi: %+v", cell)
		}
	}
	// Cap par break, return nahi: DOM scan phir bhi chala (skip named).
	domRan := false
	for _, sk := range skips {
		if strings.Contains(sk, "DOM sink scan") {
			domRan = true
		}
	}
	if !domRan {
		t.Fatalf("cap ke baad DOM scan nahi chala, skips=%v", skips)
	}
}

func TestNext140SQLIXSSCancelledAllNotTested(t *testing.T) {
	_, inv := next140Twin(t)
	inv.Endpoints = inv.Endpoints[:1]
	scope := next140Scope()
	c := core.NewClient(scope)
	col := &cellCollector{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opts := core.RunOptions{Ctx: ctx, OnCell: col.sink}
	sqliPoints, _ := CollectSQLIDeepPoints(inv, "")
	xssPoints, _ := CollectXSSDeepPoints(inv, "")
	RunSQLIDeepOpts(c, inv, scope, true, "", opts)
	RunXSSDeepOpts(c, inv, scope, true, "", opts)
	for class, want := range map[string]int{"sqli": len(sqliPoints), "xss": len(xssPoints)} {
		cells := next140AssertDenominator(t, col.cells, class, want)
		for _, cell := range cells {
			if cell.Verdict != core.CellNotTested || !strings.Contains(cell.Reason, "cancelled") {
				t.Fatalf("%s cancelled cell not-tested/cancelled nahi: %+v", class, cell)
			}
		}
	}
}

func TestNext140SQLIDeadBaselineDegraded(t *testing.T) {
	scope := next140Scope()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/dead", URL: "http://127.0.0.1:1/dead", Params: []string{"q"}},
	}}
	c := core.NewClient(scope)
	col := &cellCollector{}
	points, _ := CollectSQLIDeepPoints(inv, "")
	RunSQLIDeepOpts(c, inv, scope, true, "", core.RunOptions{OnCell: col.sink})
	cells := next140AssertDenominator(t, col.cells, "sqli", len(points))
	for _, cell := range cells {
		if cell.Verdict != core.CellDegraded || !strings.Contains(cell.Reason, "baseline") {
			t.Fatalf("dead baseline degraded/baseline-wajah nahi: %+v", cell)
		}
	}
}

func TestNext140XSSMarker403DegradedNotClean(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/waf403", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("blocked by filter"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := next140Scope()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/waf403", URL: srv.URL + "/waf403", Params: []string{"q"}},
	}}
	c := core.NewClient(scope)
	col := &cellCollector{}
	points, _ := CollectXSSDeepPoints(inv, "")
	RunXSSDeepOpts(c, inv, scope, true, "", core.RunOptions{OnCell: col.sink})
	cells := next140AssertDenominator(t, col.cells, "xss", len(points))
	for _, cell := range cells {
		if cell.Verdict != core.CellDegraded || !strings.Contains(cell.Reason, "waf-blocked") {
			t.Fatalf("marker 403 degraded waf-blocked nahi (proven-clean jhooth hoga): %+v", cell)
		}
	}
}

func TestNext140XSSNoReflectionCleanCellCounted(t *testing.T) {
	_, inv := next140Twin(t)
	inv.Endpoints = inv.Endpoints[:1]
	scope := next140Scope()
	c := core.NewClient(scope)
	col := &cellCollector{}
	points, _ := CollectXSSDeepPoints(inv, "")
	_, stats, _ := RunXSSDeepOpts(c, inv, scope, true, "", core.RunOptions{OnCell: col.sink})
	cells := next140AssertDenominator(t, col.cells, "xss", len(points))
	q := next140FindCell(cells, "/clean", "q", "query")
	// Inert marker dual-role: control bhi, reflect probe bhi --
	// probes=1 counted, cell gayab nahi, proven-clean reflect.
	if q == nil || q.Verdict != core.CellProvenClean || q.Method != "reflect" || q.Probes != 1 || !q.ControlOK {
		t.Fatalf("no-reflection clean cell counted nahi: %+v", q)
	}
	probes := 0
	for _, cell := range cells {
		probes += cell.Probes
	}
	if probes != stats.Probes {
		t.Fatalf("cell probes=%d stats=%d", probes, stats.Probes)
	}
}

func TestNext140SQLILoginGateDenyDegradedRanZero(t *testing.T) {
	var fullFormBypass atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "POST" {
			body, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(body))
			// Login-bypass full form bhejta hai (dono field);
			// error/boolean probe single-field hain.
			if vals.Has("username") && vals.Has("password") &&
				(vals.Get("username") == "' OR '1'='1" || vals.Get("password") == "' OR '1'='1") {
				fullFormBypass.Add(1)
			}
		}
		_, _ = w.Write([]byte("<html><body>login page sign in form</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := next140Scope()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/login", URL: srv.URL + "/login",
			Forms: []discovery.Form{{Action: "/login", Method: "POST", Inputs: []string{"username", "password"}}}},
	}}
	c := core.NewClient(scope)
	col := &cellCollector{}
	_, opts := gateWith(t, gate.DecisionDeny)
	opts.OnCell = col.sink
	points, _ := CollectSQLIDeepPoints(inv, "")
	RunSQLIDeepOpts(c, inv, scope, true, "", opts)
	if fullFormBypass.Load() != 0 {
		t.Fatalf("bina approve login-bypass ran %d, want 0", fullFormBypass.Load())
	}
	cells := next140AssertDenominator(t, col.cells, "sqli", len(points))
	postDegraded := 0
	for _, cell := range cells {
		if cell.ParamKind == "post-form" {
			postDegraded++
			if cell.Verdict != core.CellDegraded || !strings.Contains(cell.Reason, "approve-gate") ||
				!strings.Contains(cell.Reason, "login-bypass") {
				t.Fatalf("login gate-deny cell degraded approve-gate nahi: %+v", cell)
			}
		}
	}
	if postDegraded != 2 {
		t.Fatalf("post-form cells=%d want 2", postDegraded)
	}
}

func TestNext140XSSStoredBlindGateDenyDegradedRanZero(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	var storedSubmits, blindSubmits, oastHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/comment", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == "POST" {
			body, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(body))
			v := vals.Get("text")
			if strings.HasPrefix(v, "<svg/onload=SHIKARI_XSS_7x9") {
				storedSubmits.Add(1)
			}
			if strings.Contains(v, "/oast/") || strings.HasPrefix(v, "<img") {
				blindSubmits.Add(1)
			}
		}
		_, _ = w.Write([]byte("<html><body>comment page</body></html>"))
	})
	mux.HandleFunc("/oast/", func(w http.ResponseWriter, r *http.Request) {
		oastHits.Add(1)
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := next140Scope()
	scope.OASTURL = srv.URL
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/comment", URL: srv.URL + "/comment",
			Forms: []discovery.Form{{Action: "/comment", Method: "POST", Inputs: []string{"text"}}}},
	}}
	c := core.NewClient(scope)
	col := &cellCollector{}
	_, opts := gateWith(t, gate.DecisionDeny)
	opts.OnCell = col.sink
	points, _ := CollectXSSDeepPoints(inv, "")
	RunXSSDeepOpts(c, inv, scope, true, "", opts)
	if storedSubmits.Load() != 0 || blindSubmits.Load() != 0 || oastHits.Load() != 0 {
		t.Fatalf("bina approve gated ran: stored=%d blind=%d oast=%d, want 0/0/0",
			storedSubmits.Load(), blindSubmits.Load(), oastHits.Load())
	}
	cells := next140AssertDenominator(t, col.cells, "xss", len(points))
	post := next140FindCell(cells, "/comment", "text", "post-form")
	if post == nil || post.Verdict != core.CellDegraded ||
		!strings.Contains(post.Reason, "approve-gate") ||
		!strings.Contains(post.Reason, "stored") || !strings.Contains(post.Reason, "blind") {
		t.Fatalf("stored/blind gate-deny cell degraded approve-gate nahi: %+v", post)
	}
}

func TestNext140SQLIBooleanArmTransportDegraded(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/boolarm", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// FALSE arm transport par mar jata hai (connection band).
		if strings.Contains(q, "1=2") || strings.Contains(q, "5*5=24") {
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>search listing page with rows</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := next140Scope()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/boolarm", URL: srv.URL + "/boolarm", Params: []string{"q"}},
	}}
	c := core.NewClient(scope)
	col := &cellCollector{}
	points, _ := CollectSQLIDeepPoints(inv, "")
	RunSQLIDeepOpts(c, inv, scope, true, "", core.RunOptions{OnCell: col.sink})
	cells := next140AssertDenominator(t, col.cells, "sqli", len(points))
	q := next140FindCell(cells, "/boolarm", "q", "query")
	if q == nil || q.Verdict != core.CellDegraded ||
		!strings.Contains(q.Reason, "incomplete") || !strings.Contains(q.Reason, "boolean") {
		t.Fatalf("boolean ek-arm nil degraded incomplete nahi (na candidate na clean): %+v", q)
	}
}
