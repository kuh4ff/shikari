package pack

// Root-cause lane C SSTI lab: the 0.126 bundle FP (homepage
// containing "49"/"56" blind-confirming 17 params x 4 engines)
// must yield zero candidates; a genuine evaluator yields one;
// a page that already contains the unique products, or that
// computes arithmetic from literal text, yields zero.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func sstiLabScope() *core.Scope {
	return &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH"},
	}
}

var sstiEvalRes = []*regexp.Regexp{
	regexp.MustCompile(`\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}`),
	regexp.MustCompile(`\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}`),
	regexp.MustCompile(`<%=\s*(\d+)\s*\*\s*(\d+)\s*%>`),
	regexp.MustCompile(`#\{\s*(\d+)\s*\*\s*(\d+)\s*\}`),
}

func sstiLabServer() *httptest.Server {
	mux := http.NewServeMux()
	// Homepage FP fixture: 49/56 substrings everywhere, params
	// ignored, no evaluation. Old detector: candidate per param.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>build 49.56 chunk 4900 5600 price 49 items 56</html>")
	})
	// Page already containing the unique products as content.
	mux.HandleFunc("/static-products", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>order 7006652 total 7007886</html>")
	})
	// Genuine template evaluation.
	mux.HandleFunc("/eval", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		for _, re := range sstiEvalRes {
			if m := re.FindStringSubmatch(q); m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				fmt.Fprintf(w, "result: %d", a*b)
				return
			}
		}
		fmt.Fprintf(w, "hello %s", q)
	})
	// Arithmetic echo: computes N*M from literal text too, so
	// the literal control must kill the candidate.
	mux.HandleFunc("/calc", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		re := regexp.MustCompile(`(\d+)\s*\*\s*(\d+)`)
		if m := re.FindStringSubmatch(q); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "result: %d", a*b)
			return
		}
		fmt.Fprintf(w, "hello %s", q)
	})
	return httptest.NewServer(mux)
}

func TestSSTIDeepLabFalsePositivesAndTruePositive(t *testing.T) {
	srv := sstiLabServer()
	defer srv.Close()
	scope := sstiLabScope()
	c := core.NewClient(scope)
	homeParams := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q"}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: srv.URL + "/?a=1", Params: homeParams, Kind: "route"},
		{Method: "GET", Path: "/static-products", URL: srv.URL + "/static-products?name=x", Params: []string{"name"}, Kind: "route"},
		{Method: "GET", Path: "/calc", URL: srv.URL + "/calc?name=x", Params: []string{"name"}, Kind: "route"},
		{Method: "GET", Path: "/eval", URL: srv.URL + "/eval?name=x", Params: []string{"name"}, Kind: "route"},
	}}
	cands, stats, _ := RunSSTIDeep(c, inv, scope, true)
	if len(cands) != 1 {
		t.Fatalf("candidates = %d (%+v), want exactly 1 (only /eval)", len(cands), cands)
	}
	if !strings.Contains(cands[0].URL, "/eval") {
		t.Fatalf("candidate URL = %s, want /eval", cands[0].URL)
	}
	if stats.MathHits != 1 {
		t.Errorf("MathHits = %d, want 1", stats.MathHits)
	}
	// Reconfirm the genuine candidate: must reproduce with the
	// literal control clean.
	if ok, reason := ReconfirmSSTIDeep(c, cands[0]); !ok {
		t.Errorf("reconfirm genuine SSTI failed: %s", reason)
	}
	// A legacy-style candidate pointing at the homepage FP
	// fixture must not reconfirm.
	legacy := cands[0]
	legacy.URL = srv.URL + "/?a=[PAYLOAD]"
	legacy.Proof = strings.Replace(legacy.Proof, "param=name", "param=a", 1)
	if ok, reason := ReconfirmSSTIDeep(c, legacy); ok {
		t.Errorf("reconfirm homepage FP confirmed (%s), want reject", reason)
	}
}
