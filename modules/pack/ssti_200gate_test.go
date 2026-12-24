package pack

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// sstiGateServer is the fix-(c) fixture (2026-12-03): /blocked
// answers every request 403 with a Cloudflare-style block page
// whose footer IP contains "49" and whose Ray ID contains "56"
// -- exactly the r8 hostinger.com false positive, where
// "{{7*7}}" -> 49 and "{{7*8}}" -> 56 (blind-confirmed) was
// minted from 403 pages (baseline 301). /probe403 answers the
// benign baseline 200 but blocks every template probe 403 with
// the same coincidental numbers, so only the probe-200 gate can
// stop it. /live is a genuine 200 template evaluation. /err500
// answers the baseline 200 and every template probe 500 with a
// Jinja2 error: the error-disclosure branch must still fire,
// because genuine template errors legitimately arrive on 500s.
func sstiGateServer() *httptest.Server {
	cfBlock := `<html><head><title>Attention Required! | Cloudflare</title></head><body><p>Ray ID: 56ab12cd34</p><span id="cf-footer-ip">49.15.115.157</span></body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/blocked", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, cfBlock)
	})
	mux.HandleFunc("/probe403", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "*") && (strings.Contains(q, "{{") || strings.Contains(q, "${") || strings.Contains(q, "<%=") || strings.Contains(q, "#{")) {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, cfBlock)
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/live", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		tpl := strings.Contains(q, "{{") || strings.Contains(q, "${") || strings.Contains(q, "<%=") || strings.Contains(q, "#{")
		switch {
		case tpl && strings.Contains(q, "1234*5678"):
			fmt.Fprint(w, "result: 7006652")
		case tpl && strings.Contains(q, "1234*5679"):
			fmt.Fprint(w, "result: 7007886")
		default:
			fmt.Fprint(w, "ok")
		}
	})
	mux.HandleFunc("/err500", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "{{") || strings.Contains(q, "${") || strings.Contains(q, "<%=") || strings.Contains(q, "#{") {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "jinja2.exceptions.TemplateError: unexpected end of template")
			return
		}
		fmt.Fprint(w, "ok")
	})
	return httptest.NewServer(mux)
}

func sstiGateScope() *core.Scope {
	return &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH"},
	}
}

// TestRunSSTIDeepNon200NoCandidate: the 403-baseline point and
// the 403-probe point must yield zero candidates (and a
// "not live 200" skip) while the genuine 200 evaluation still
// yields exactly one blind-confirmed candidate.
func TestRunSSTIDeepNon200NoCandidate(t *testing.T) {
	srv := sstiGateServer()
	defer srv.Close()
	scope := sstiGateScope()
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, path := range []string{"/blocked", "/probe403", "/live"} {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "GET", Path: path,
			URL: srv.URL + path, Params: []string{"q"},
		})
	}
	cands, _, skips := RunSSTIDeep(c, inv, scope, true)
	if len(cands) != 1 {
		t.Fatalf("want exactly 1 candidate (the 200 live point), got %d: %+v", len(cands), cands)
	}
	if !strings.Contains(cands[0].URL, "/live") {
		t.Fatalf("the one candidate must be /live, got %s", cands[0].URL)
	}
	if !strings.Contains(cands[0].Proof, "blind-confirmed") {
		t.Fatalf("the /live candidate must be blind-confirmed, got proof %q", cands[0].Proof)
	}
	joined := strings.Join(skips, " ")
	if !strings.Contains(joined, "not live 200") {
		t.Fatalf("want a 'not live 200' skip for the 403-baseline point, got %v", skips)
	}
}

// TestRunSSTIDeepErrorBranchStillFiresOn500: the probe-200 gate
// applies to math evaluation only. A 500 template-error
// disclosure (baseline 200, probe 500 naming the engine) must
// still yield an error-disclosure candidate.
func TestRunSSTIDeepErrorBranchStillFiresOn500(t *testing.T) {
	srv := sstiGateServer()
	defer srv.Close()
	scope := sstiGateScope()
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/err500",
		URL: srv.URL + "/err500", Params: []string{"q"},
	})
	cands, _, _ := RunSSTIDeep(c, inv, scope, true)
	if len(cands) != 1 {
		t.Fatalf("want exactly 1 error-disclosure candidate, got %d: %+v", len(cands), cands)
	}
	if !strings.Contains(cands[0].Title, "template error") {
		t.Fatalf("the candidate must be template-error disclosure, got title %q", cands[0].Title)
	}
}
