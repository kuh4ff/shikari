package main

// NEXT142 chain A-batch twin proof: 7 hop safe-probe mapping,
// approve override, evidenced-shape grant, 23-slot wajah,
// reserve floor/scale, overrun fail-closed. Seeded twin /
// httptest hi, asal target 0, confirmed/payable daava 0.

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/hunters"
	"shikari/core/planner"
	"shikari/discovery"
)

type twin142 struct {
	srv   *httptest.Server
	count int64
	paths []string
	hdrs  []http.Header
}

func newTwin142(t *testing.T, h http.HandlerFunc) *twin142 {
	t.Helper()
	tw := &twin142{}
	tw.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&tw.count, 1)
		tw.paths = append(tw.paths, r.Method+" "+r.URL.RequestURI())
		tw.hdrs = append(tw.hdrs, r.Header.Clone())
		h(w, r)
	}))
	t.Cleanup(tw.srv.Close)
	return tw
}

func (tw *twin142) requests() int { return int(atomic.LoadInt64(&tw.count)) }

// exec142 executor twin par: scope 127.0.0.1, inventory me ek
// exact-bind endpoint, own session cookie thread ke saath.
func exec142(tw *twin142, path string) chainGenerationExecutor {
	scope := &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 1000,
		AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: path, URL: tw.srv.URL + path, Kind: "api"},
	}}
	return chainGenerationExecutor{
		client: core.NewClient(scope), scope: scope, inv: inv,
		sessions: []core.Session{{Role: "test-a", Target: "127.0.0.1", Cookie: "session=own-session-value"}},
	}
}

func hop142(tw *twin142, chain, step, hunter, path string) chainGenerationHop {
	return chainGenerationHop{Host: "127.0.0.1", Hop: chainNextHop{
		ChainID: chain, StepID: step, Hunter: hunter, State: "hypothesised",
		PayoffRank: 1, HypothesisID: "hyp-" + step, Endpoint: tw.srv.URL + path,
		Method: "GET", PrevStepID: "prev"}}
}

func TestNext142CorsCredHeaderPairTwin(t *testing.T) {
	// Vuln twin: marker Origin reflect + ACAC, sirf cookie ke saath.
	vuln := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			if r.Header.Get("Cookie") != "" {
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}
		fmt.Fprint(w, `{"own":true}`)
	})
	e := exec142(vuln, "/api/me")
	e.sessionPair = true
	p := e.execute(hop142(vuln, "chain.cors-cred", "credentialed-read-proof", "H01", "/api/me"), 4)
	if p.Outcome != "probed-candidate" || len(p.Candidates) != 1 {
		t.Fatalf("vuln cors outcome=%s cands=%d reason=%s", p.Outcome, len(p.Candidates), p.Reason)
	}
	if vuln.requests() != 4 || p.Probes != 4 {
		t.Fatalf("cors gin-ti requests=%d probes=%d, want exact 4/4", vuln.requests(), p.Probes)
	}
	if strings.Contains(p.Reason, "pair-absent-thinner") {
		t.Fatalf("pair maujud par thinner galat: %s", p.Reason)
	}
	// Pair absent: probe chale, thinner named.
	e2 := exec142(vuln, "/api/me")
	p2 := e2.execute(hop142(vuln, "chain.cors-cred", "credentialed-read-proof", "H01", "/api/me"), 4)
	if p2.Outcome != "probed-candidate" || !strings.Contains(p2.Reason, "pair-absent-thinner") {
		t.Fatalf("pair-absent outcome=%s reason=%s", p2.Outcome, p2.Reason)
	}
	// Clean twin: sirf apna origin.
	clean := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "http://"+r.Host)
		fmt.Fprint(w, `{"own":true}`)
	})
	pc := exec142(clean, "/api/me").execute(hop142(clean, "chain.cors-cred", "credentialed-read-proof", "H01", "/api/me"), 4)
	if pc.Outcome != "probed-clean" || len(pc.Candidates) != 0 || clean.requests() != 4 {
		t.Fatalf("clean cors outcome=%s cands=%d req=%d reason=%s", pc.Outcome, len(pc.Candidates), clean.requests(), pc.Reason)
	}
	// FP trap: ACAO:* bina ACAC candidate nahi.
	star := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		fmt.Fprint(w, `{"own":true}`)
	})
	ps := exec142(star, "/api/me").execute(hop142(star, "chain.cors-cred", "credentialed-read-proof", "H01", "/api/me"), 4)
	if ps.Outcome != "probed-clean" || len(ps.Candidates) != 0 {
		t.Fatalf("star FP outcome=%s cands=%d", ps.Outcome, len(ps.Candidates))
	}
}

func TestNext142CorsNoSessionBlockedNamed(t *testing.T) {
	tw := newTwin142(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{}`) })
	e := exec142(tw, "/api/me")
	e.sessions = nil
	p := e.execute(hop142(tw, "chain.cors-cred", "credentialed-read-proof", "H01", "/api/me"), 4)
	if p.Outcome != "blocked:no-own-session" || tw.requests() != 0 || p.Probes != 0 {
		t.Fatalf("no-session outcome=%s req=%d probes=%d reason=%s", p.Outcome, tw.requests(), p.Probes, p.Reason)
	}
}

func jwt142(header, payload, sig string) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return enc(header) + "." + enc(payload) + "." + sig
}

func TestNext142JWTHeaderInjectionOwnTokenTwin(t *testing.T) {
	own := jwt142(`{"alg":"HS256","kid":"registered-1"}`, `{"sub":"own-account"}`, "ownsig")
	// Vuln twin: alg=none / kid=marker / jku marker accept (own
	// identity), galat-key + tampered reject.
	vuln := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		parts := strings.Split(tok, ".")
		hdr := ""
		if len(parts) == 3 {
			b, _ := base64.RawURLEncoding.DecodeString(parts[0])
			hdr = string(b)
		}
		switch {
		case tok == own, strings.Contains(hdr, `"alg":"none"`),
			strings.Contains(hdr, "marker"), strings.Contains(hdr, "jku"):
			fmt.Fprint(w, `{"id":"own-account"}`)
		default:
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"bad token"}`)
		}
	})
	e := exec142(vuln, "/api/me")
	e.ownJWT = own
	p := e.execute(hop142(vuln, "chain.jwt-session", "header-injection", "PSW12", "/api/me"), 6)
	if p.Outcome != "probed-candidate" || len(p.Candidates) != 1 || vuln.requests() != 6 {
		t.Fatalf("vuln jwt outcome=%s cands=%d req=%d reason=%s", p.Outcome, len(p.Candidates), vuln.requests(), p.Reason)
	}
	if strings.Contains(p.Reason, own) || strings.Contains(p.Candidates[0].Proof, own) {
		t.Fatalf("own token value leak reason/proof me")
	}
	// Clean twin: sirf asal token.
	clean := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") == own {
			fmt.Fprint(w, `{"id":"own-account"}`)
			return
		}
		w.WriteHeader(401)
	})
	ec := exec142(clean, "/api/me")
	ec.ownJWT = own
	pc := ec.execute(hop142(clean, "chain.jwt-session", "header-injection", "PSW12", "/api/me"), 6)
	if pc.Outcome != "probed-clean" || len(pc.Candidates) != 0 || clean.requests() != 6 {
		t.Fatalf("clean jwt outcome=%s cands=%d req=%d reason=%s", pc.Outcome, len(pc.Candidates), clean.requests(), pc.Reason)
	}
	// Bina own token blocked named, ran 0.
	en := exec142(clean, "/api/me")
	pn := en.execute(hop142(clean, "chain.jwt-session", "header-injection", "PSW12", "/api/me"), 6)
	if pn.Outcome != "blocked:no-own-token" || clean.requests() != 6 {
		t.Fatalf("no-token outcome=%s req=%d", pn.Outcome, clean.requests())
	}
}

func TestNext142JWTWrongKeyControl401(t *testing.T) {
	own := jwt142(`{"alg":"HS256","kid":"registered-1"}`, `{"sub":"own-account"}`, "ownsig")
	// FP trap twin: variant par 500 parse-error, asal 200,
	// galat-key/tampered 401 -- 500 accept nahi, candidate 0.
	tw := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == own {
			fmt.Fprint(w, `{"id":"own-account"}`)
			return
		}
		parts := strings.Split(tok, ".")
		hdr := ""
		if len(parts) == 3 {
			b, _ := base64.RawURLEncoding.DecodeString(parts[0])
			hdr = string(b)
		}
		if strings.Contains(hdr, "marker") || strings.Contains(hdr, "none") || strings.Contains(hdr, "jku") {
			w.WriteHeader(500)
			fmt.Fprint(w, `parse error`)
			return
		}
		w.WriteHeader(401)
	})
	e := exec142(tw, "/api/me")
	e.ownJWT = own
	p := e.execute(hop142(tw, "chain.jwt-session", "header-injection", "PSW12", "/api/me"), 6)
	if p.Outcome != "probed-clean" || len(p.Candidates) != 0 {
		t.Fatalf("500-FP jwt outcome=%s cands=%d reason=%s", p.Outcome, len(p.Candidates), p.Reason)
	}
	if !strings.Contains(p.Reason, "galat-key") || !strings.Contains(p.Reason, "401") {
		t.Fatalf("wrong-key control wajah named nahi: %s", p.Reason)
	}
}

func TestNext142UploadStoredShapeNoNewUpload(t *testing.T) {
	var methods []string
	vuln := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if strings.Contains(r.URL.Path, "marker-absent") {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<b>shikari-marker</b>`)
	})
	e := exec142(vuln, "/uploads/own-marker.html")
	e.ownUploadBound = true
	p := e.execute(hop142(vuln, "chain.upload-xss", "stored-xss", "H16", "/uploads/own-marker.html"), 3)
	if p.Outcome != "probed-candidate" || len(p.Candidates) != 1 || vuln.requests() != 3 {
		t.Fatalf("vuln upload outcome=%s cands=%d req=%d reason=%s", p.Outcome, len(p.Candidates), vuln.requests(), p.Reason)
	}
	for _, m := range methods {
		if m != "GET" && m != "HEAD" {
			t.Fatalf("upload method %s chala, naya upload 0 hona chahiye", m)
		}
	}
	// Clean twin: attachment.
	clean := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "marker-absent") {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=own-marker.html")
		fmt.Fprint(w, `shikari-marker`)
	})
	ec := exec142(clean, "/uploads/own-marker.html")
	ec.ownUploadBound = true
	pc := ec.execute(hop142(clean, "chain.upload-xss", "stored-xss", "H16", "/uploads/own-marker.html"), 3)
	if pc.Outcome != "probed-clean" || len(pc.Candidates) != 0 {
		t.Fatalf("clean upload outcome=%s cands=%d reason=%s", pc.Outcome, len(pc.Candidates), pc.Reason)
	}
	// Bind sabit nahi: blocked, ran 0.
	en := exec142(clean, "/uploads/own-marker.html")
	pn := en.execute(hop142(clean, "chain.upload-xss", "stored-xss", "H16", "/uploads/own-marker.html"), 3)
	if pn.Outcome != "blocked:no-own-upload-evidence" || clean.requests() != 3 {
		t.Fatalf("no-bind upload outcome=%s req=%d", pn.Outcome, clean.requests())
	}
}

func TestNext142CachePoisonOwnBusterOnly(t *testing.T) {
	// Vuln twin: unkeyed X-Forwarded-Host cache me persist,
	// sirf usi unique URL par; shared URL par request aaye to
	// gin-ti alag (assert 0).
	cache := map[string]string{}
	shared := 0
	vuln := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("shikari_cb") == "" {
			shared++
		}
		key := r.URL.RequestURI()
		if body, ok := cache[key]; ok {
			w.Header().Set("X-Cache", "HIT")
			fmt.Fprint(w, body)
			return
		}
		body := "host=" + r.Header.Get("X-Forwarded-Host")
		cache[key] = body
		w.Header().Set("X-Cache", "MISS")
		fmt.Fprint(w, body)
	})
	p := exec142(vuln, "/page").execute(hop142(vuln, "chain.cache-xss", "poison-xss", "PSW11", "/page"), 6)
	if p.Outcome != "probed-candidate" || len(p.Candidates) != 1 {
		t.Fatalf("vuln cache outcome=%s cands=%d reason=%s", p.Outcome, len(p.Candidates), p.Reason)
	}
	if shared != 0 || vuln.requests() > 6 {
		t.Fatalf("shared URL request=%d req=%d, want 0/<=6", shared, vuln.requests())
	}
	// Clean twin: Vary sahi, persist nahi.
	clean := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "X-Forwarded-Host")
		fmt.Fprint(w, "host="+r.Header.Get("X-Forwarded-Host"))
	})
	pc := exec142(clean, "/page").execute(hop142(clean, "chain.cache-xss", "poison-xss", "PSW11", "/page"), 6)
	if pc.Outcome != "probed-clean" || len(pc.Candidates) != 0 || clean.requests() > 6 {
		t.Fatalf("clean cache outcome=%s cands=%d req=%d reason=%s", pc.Outcome, len(pc.Candidates), clean.requests(), pc.Reason)
	}
}

func TestNext142SecretAPIShapeOnlySecretNeverUsed(t *testing.T) {
	const foundSecret = "found-secret-value-never-use"
	vuln := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") == "own-api-key" {
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(401)
	})
	e := exec142(vuln, "/api/data")
	e.ownAPIKey = "own-api-key"
	hop := hop142(vuln, "chain.secret-api", "api-position", "PSW06", "/api/data")
	hop.Hop.Stop = "secret-shape " + foundSecret
	p := e.execute(hop, 4)
	if p.Outcome != "probed-candidate" || len(p.Candidates) != 1 || vuln.requests() != 4 {
		t.Fatalf("vuln secret outcome=%s cands=%d req=%d reason=%s", p.Outcome, len(p.Candidates), vuln.requests(), p.Reason)
	}
	for _, h := range vuln.hdrs {
		for _, vs := range h {
			for _, v := range vs {
				if strings.Contains(v, foundSecret) {
					t.Fatalf("mila secret request me use hua")
				}
			}
		}
	}
	if strings.Contains(p.Reason+p.Candidates[0].Proof, foundSecret) ||
		strings.Contains(p.Reason+p.Candidates[0].Proof, "own-api-key") {
		t.Fatalf("secret/key value reason/proof me leak")
	}
	// Clean twin: sab reject.
	clean := newTwin142(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	ec := exec142(clean, "/api/data")
	ec.ownAPIKey = "own-api-key"
	pc := ec.execute(hop142(clean, "chain.secret-api", "api-position", "PSW06", "/api/data"), 4)
	if pc.Outcome != "probed-clean" || len(pc.Candidates) != 0 {
		t.Fatalf("clean secret outcome=%s cands=%d reason=%s", pc.Outcome, len(pc.Candidates), pc.Reason)
	}
	// Bina own key: sirf unauth shape (2 probe), thinner named.
	en := exec142(clean, "/api/data")
	pn := en.execute(hop142(clean, "chain.secret-api", "api-position", "PSW06", "/api/data"), 4)
	if pn.Outcome != "blocked:no-own-api-key" || pn.Probes != 2 || !strings.Contains(pn.Reason, "thinner") {
		t.Fatalf("no-key outcome=%s probes=%d reason=%s", pn.Outcome, pn.Probes, pn.Reason)
	}
}

func TestNext142OAuthRedirectLocationShapeNoExchange(t *testing.T) {
	tokenHits := 0
	vuln := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "token") {
			tokenHits++
			w.WriteHeader(200)
			return
		}
		ru := r.URL.Query().Get("redirect_uri")
		w.Header().Set("Location", ru+"?code=marker-code-value&state=xyz")
		w.WriteHeader(302)
	})
	p := exec142(vuln, "/oauth/authorize").execute(
		hop142(vuln, "chain.redirect-oauth", "oauth-code", "PSW15", "/oauth/authorize"), 4)
	if p.Outcome != "probed-candidate" || len(p.Candidates) != 1 || vuln.requests() != 4 {
		t.Fatalf("vuln oauth outcome=%s cands=%d req=%d reason=%s", p.Outcome, len(p.Candidates), vuln.requests(), p.Reason)
	}
	if tokenHits != 0 {
		t.Fatalf("token endpoint request %d, exchange 0 hona chahiye", tokenHits)
	}
	if strings.Contains(p.Reason+p.Candidates[0].Proof, "marker-code-value") {
		t.Fatalf("code value redact nahi hua")
	}
	// Clean twin: allowlist error, asal host hi.
	clean := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		ru := r.URL.Query().Get("redirect_uri")
		if strings.Contains(ru, "marker.example") {
			w.WriteHeader(400)
			fmt.Fprint(w, "redirect_uri not allowed")
			return
		}
		w.Header().Set("Location", ru+"?code=owncode&state=xyz")
		w.WriteHeader(302)
	})
	pc := exec142(clean, "/oauth/authorize").execute(
		hop142(clean, "chain.redirect-oauth", "oauth-code", "PSW15", "/oauth/authorize"), 4)
	if pc.Outcome != "probed-clean" || len(pc.Candidates) != 0 || clean.requests() != 4 {
		t.Fatalf("clean oauth outcome=%s cands=%d req=%d reason=%s", pc.Outcome, len(pc.Candidates), clean.requests(), pc.Reason)
	}
}

func TestNext142CookieScopeShapeNoSend(t *testing.T) {
	vuln := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=abc; Domain=example.test; Path=/; HttpOnly; SameSite=Lax")
		fmt.Fprint(w, `{"id":"own"}`)
	})
	p := exec142(vuln, "/api/me").execute(
		hop142(vuln, "chain.subdomain-cookie", "cookie-scope", "H09", "/api/me"), 2)
	if p.Outcome != "probed-candidate" || len(p.Candidates) != 1 || vuln.requests() > 2 {
		t.Fatalf("vuln cookie outcome=%s cands=%d req=%d reason=%s", p.Outcome, len(p.Candidates), vuln.requests(), p.Reason)
	}
	for _, path := range vuln.paths {
		if !strings.Contains(path, "/api/me") {
			t.Fatalf("cookie dusri jagah bheja: %s", path)
		}
	}
	if strings.Contains(p.Reason+p.Candidates[0].Proof, "session=abc") {
		t.Fatalf("cookie value leak")
	}
	// Clean twin: host-only.
	clean := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=abc; Path=/; HttpOnly")
		fmt.Fprint(w, `{"id":"own"}`)
	})
	pc := exec142(clean, "/api/me").execute(
		hop142(clean, "chain.subdomain-cookie", "cookie-scope", "H09", "/api/me"), 2)
	if pc.Outcome != "probed-clean" || len(pc.Candidates) != 0 || clean.requests() > 2 {
		t.Fatalf("clean cookie outcome=%s cands=%d req=%d reason=%s", pc.Outcome, len(pc.Candidates), clean.requests(), pc.Reason)
	}
	// Bina session blocked, ran 0.
	en := exec142(clean, "/api/me")
	en.sessions = nil
	pn := en.execute(hop142(clean, "chain.subdomain-cookie", "cookie-scope", "H09", "/api/me"), 2)
	if pn.Outcome != "blocked:no-own-session" {
		t.Fatalf("no-session cookie outcome=%s", pn.Outcome)
	}
}

func TestNext142ApproveOverrideTable(t *testing.T) {
	// Override table exact: cors/jwt/cache payloads,
	// upload/secret/oauth/cookie none -- contract ulta ho tab bhi.
	want := map[string]string{
		"chain.cors-cred/credentialed-read-proof": "payloads",
		"chain.jwt-session/header-injection":      "payloads",
		"chain.cache-xss/poison-xss":              "payloads",
		"chain.upload-xss/stored-xss":             "",
		"chain.secret-api/api-position":           "",
		"chain.redirect-oauth/oauth-code":         "",
		"chain.subdomain-cookie/cookie-scope":     "",
	}
	for key, class := range want {
		parts := strings.SplitN(key, "/", 2)
		slot, ok := chainHopSlotFor(parts[0], parts[1])
		if !ok || slot.Approve != class {
			t.Fatalf("%s approve=%q ok=%v, want %q", key, slot.Approve, ok, class)
		}
	}
	// Bina payloads-approve cors/jwt/cache ran 0 counting saboot;
	// upload/cookie bina approve read-shape chale.
	tw := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=abc; Path=/; HttpOnly")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment")
		if strings.Contains(r.URL.Path, "marker-absent") {
			w.WriteHeader(404)
			return
		}
		fmt.Fprint(w, `{"id":"own"}`)
	})
	mk := func(chain, step, hunter, path string) chainNextHop {
		return hop142(tw, chain, step, hunter, path).Hop
	}
	initial := chainLoopReport{Phase: "hunt", Hosts: []chainHostReport{{Host: "127.0.0.1", NextHops: []chainNextHop{
		mk("chain.cors-cred", "credentialed-read-proof", "H01", "/api/me"),
		mk("chain.jwt-session", "header-injection", "PSW12", "/api/me"),
		mk("chain.cache-xss", "poison-xss", "PSW11", "/page"),
		mk("chain.upload-xss", "stored-xss", "H16", "/uploads/own-marker.html"),
		mk("chain.subdomain-cookie", "cookie-scope", "H09", "/api/me"),
	}}}}
	e := exec142(tw, "/api/me")
	e.inv.Endpoints = append(e.inv.Endpoints,
		discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/page", URL: tw.srv.URL + "/page"},
		discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/uploads/own-marker.html", URL: tw.srv.URL + "/uploads/own-marker.html"})
	e.ownJWT = jwt142(`{"alg":"HS256"}`, `{"sub":"own"}`, "sig")
	e.ownUploadBound = true
	rep := runChainGenerations(chainGenerationInput{
		RunDir: t.TempDir(), Reserve: 100, MaxGenerations: 3, PerHopCap: 24,
		Approved: map[string]bool{}, Initial: initial, Execute: e.execute,
		Recompute: func(c []core.Candidate) chainLoopReport { return initial },
	})
	byStep := map[string]chainGenerationRecord{}
	for _, r := range rep.Records {
		byStep[r.StepID] = r
	}
	for _, step := range []string{"credentialed-read-proof", "header-injection", "poison-xss"} {
		r := byStep[step]
		if r.Outcome != "blocked:approve-gate" || r.Probes != 0 {
			t.Fatalf("%s bina approve outcome=%s probes=%d, want blocked:approve-gate/0", step, r.Outcome, r.Probes)
		}
		if !strings.Contains(r.Reason, "override") {
			t.Fatalf("%s journal wajah me override named nahi: %s", step, r.Reason)
		}
	}
	for _, step := range []string{"stored-xss", "cookie-scope"} {
		r := byStep[step]
		if r.Probes == 0 || strings.HasPrefix(r.Outcome, "blocked:approve") {
			t.Fatalf("%s bina approve read-shape nahi chala: outcome=%s probes=%d", step, r.Outcome, r.Probes)
		}
	}
}

func TestNext142PerHopBlockedReason23Slots(t *testing.T) {
	if len(chainHopSlots142) != 23 {
		t.Fatalf("slot gin-ti %d, want 23", len(chainHopSlots142))
	}
	kinds := map[string]int{}
	for _, s := range chainHopSlots142 {
		kinds[s.Kind]++
		if s.Kind != "mapped" && (s.BlockedOutcome == "" || s.BlockedReason == "") {
			t.Fatalf("slot %s/%s named wajah gayab", s.ChainID, s.StepID)
		}
		if strings.Contains(s.BlockedReason, "write/session/validate class") {
			t.Fatalf("slot %s generic wajah bachi hai", s.StepID)
		}
	}
	if kinds["mapped"] != 9 || kinds["b-batch"] != 11 || kinds["never"] != 3 {
		t.Fatalf("kind gin-ti %v, want mapped9/b11/never3", kinds)
	}
	// Precedence: B-hop bina approve bhi named wajah, approve-gate
	// nahi; metadata approve ho tab bhi stop-guard probe 0.
	hops := []chainNextHop{}
	for _, s := range chainHopSlots142 {
		if s.Kind == "mapped" {
			continue
		}
		hops = append(hops, chainNextHop{ChainID: s.ChainID, StepID: s.StepID,
			Hunter: s.Hunter, State: "hypothesised", PayoffRank: 1,
			Endpoint: "http://127.0.0.1/x", Method: "GET"})
	}
	initial := chainLoopReport{Phase: "hunt", Hosts: []chainHostReport{{Host: "127.0.0.1", NextHops: hops}}}
	ran := 0
	rep := runChainGenerations(chainGenerationInput{
		RunDir: t.TempDir(), Reserve: 100, MaxGenerations: 3, PerHopCap: 24,
		Approved: map[string]bool{"payloads": true, "exploit": true, "write": true, "race": true, "graphql": true},
		Initial:  initial,
		Execute: func(hop chainGenerationHop, budget int) chainGenerationProbe {
			ran++
			return chainGenerationProbe{Probes: 1, Outcome: "probed-clean", Reason: "x"}
		},
		Recompute: func(c []core.Candidate) chainLoopReport { return initial },
	})
	if ran != 0 || rep.Probed != 0 || len(rep.Records) != 14 {
		t.Fatalf("B/never ran=%d probed=%d records=%d, want 0/0/14", ran, rep.Probed, len(rep.Records))
	}
	for _, r := range rep.Records {
		if r.Outcome == "blocked:approve-gate" || r.Reason == "" {
			t.Fatalf("precedence galat %s/%s outcome=%s reason=%q", r.ChainID, r.StepID, r.Outcome, r.Reason)
		}
		if r.StepID == "metadata-shape" && r.Outcome != "blocked:stop-guard" {
			t.Fatalf("metadata outcome=%s, want stop-guard", r.Outcome)
		}
	}
}

func TestNext142ReserveFloorChainEntry(t *testing.T) {
	runners := []planner.BudgetRunner{{Name: "sqli-deep", Families: []string{"sqli"}, BaseCap: 1200},
		{Name: "xss-deep", Families: []string{"xss"}, BaseCap: 600}}
	for i := 0; i < 9; i++ {
		runners = append(runners, planner.BudgetRunner{Name: fmt.Sprintf("r%d", i), BaseCap: 200})
	}
	// Sirf chain-entry hypothesis (injection class): floor 77.
	plan := planner.AllocateBudget([]planner.Hypothesis{
		{Class: planner.ClassInjection, PayoffRank: 3, Families: []string{"cors"}, ChainEntry: true},
	}, runners)
	if plan.Total != 3600 {
		t.Fatalf("kul %d, want 3600 wahi", plan.Total)
	}
	if plan.Reserve != 77 {
		t.Fatalf("reserve %d, want floor 77 (reason %s)", plan.Reserve, plan.ReserveReason)
	}
	sum := plan.Reserve
	for _, a := range plan.Allocations {
		sum += a.Lease
	}
	if sum != 3600 {
		t.Fatalf("leases+reserve=%d, want 3600", sum)
	}
	if !strings.Contains(plan.ReserveReason, "floor 77") || !strings.Contains(plan.ReserveReason, "chain-entry") {
		t.Fatalf("reserve wajah named nahi: %s", plan.ReserveReason)
	}
	// Family se bhi demand (flag bina).
	plan2 := planner.AllocateBudget([]planner.Hypothesis{
		{Class: planner.ClassInjection, PayoffRank: 3, Families: []string{"jwt"}},
	}, runners)
	if plan2.Reserve != 77 {
		t.Fatalf("family chain-entry reserve %d, want 77", plan2.Reserve)
	}
}

func TestNext142AggressiveReserveScaleCapped(t *testing.T) {
	// Reserve 354, ready cap jod 77, 1 host: capped 77 named.
	got, note := aggressiveReserveScale142(354, 77, 1)
	if got != 77 || note != "reserve-scale: aggressive x5 capped 77" {
		t.Fatalf("scale got=%d note=%q", got, note)
	}
	// Chhota reserve scale ho par cap se upar nahi.
	got, _ = aggressiveReserveScale142(10, 77, 1)
	if got != 50 {
		t.Fatalf("scale 10x5=%d, want 50", got)
	}
	got, _ = aggressiveReserveScale142(20, 154, 2)
	if got != 100 {
		t.Fatalf("scale 20x5=%d, want 100 (cap 154)", got)
	}
	// Per-hop cap table aggressive se bada nahi.
	slot, _ := chainHopSlotFor("chain.cors-cred", "credentialed-read-proof")
	if slot.Cap != 4 {
		t.Fatalf("cors cap %d, want 4 waisa hi", slot.Cap)
	}
}

func TestNext142BudgetOverrunFailClosed(t *testing.T) {
	hop := chainNextHop{ChainID: "chain.cors-cred", StepID: "credentialed-read-proof",
		Hunter: "H01", State: "hypothesised", PayoffRank: 1,
		Endpoint: "http://127.0.0.1/api/me", Method: "GET"}
	initial := chainLoopReport{Phase: "hunt", Hosts: []chainHostReport{{Host: "127.0.0.1",
		NextHops: []chainNextHop{hop,
			{ChainID: "chain.cache-xss", StepID: "poison-xss", Hunter: "PSW11",
				State: "hypothesised", PayoffRank: 2, Endpoint: "http://127.0.0.1/page", Method: "GET"}}}}}
	calls := 0
	rep := runChainGenerations(chainGenerationInput{
		RunDir: t.TempDir(), Reserve: 8, MaxGenerations: 3, PerHopCap: 24,
		Approved: map[string]bool{"payloads": true}, Initial: initial,
		Execute: func(h chainGenerationHop, budget int) chainGenerationProbe {
			calls++
			return chainGenerationProbe{Probes: budget + 5, Outcome: "probed-candidate",
				Reason:     "overrun twin",
				Candidates: []core.Candidate{{ID: "OVR-1", Module: "x", Title: "t", URL: h.Hop.Endpoint}}}
		},
		Recompute: func(c []core.Candidate) chainLoopReport { return initial },
	})
	if len(rep.NewCandidates) != 0 {
		t.Fatalf("overrun candidate discard nahi hua: %d", len(rep.NewCandidates))
	}
	if rep.ReserveLeft != 0 {
		t.Fatalf("ReserveLeft %d, want floor 0 (negative kabhi nahi)", rep.ReserveLeft)
	}
	if calls != 1 {
		t.Fatalf("overrun ke baad generation nahi ruki, calls=%d", calls)
	}
	found := false
	for _, r := range rep.Records {
		if r.Outcome == "blocked:budget-overrun" {
			found = true
		}
		if r.Outcome == "probed-candidate" {
			t.Fatalf("overrun probed-candidate bana")
		}
	}
	if !found {
		t.Fatalf("blocked:budget-overrun record gayab: %+v", rep.Records)
	}
}

func TestNext142CandidateShapeGrantNotFullPosition(t *testing.T) {
	vuln := newTwin142(t, func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			if r.Header.Get("Cookie") != "" {
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}
		fmt.Fprint(w, `{"own":true}`)
	})
	e := exec142(vuln, "/api/me")
	e.sessionPair = true
	p := e.execute(hop142(vuln, "chain.cors-cred", "credentialed-read-proof", "H01", "/api/me"), 4)
	if len(p.Candidates) != 1 {
		t.Fatalf("candidate %d, want 1 (%s)", len(p.Candidates), p.Reason)
	}
	cand := p.Candidates[0]
	joined := strings.Join(cand.Signals, " ")
	for _, want := range []string{"evidenced-shape", "bind:host=127.0.0.1",
		"bind:endpoint=", "bind:account=own-test-account", "proofref:", "expiry:"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("shape signal %q gayab: %s", want, joined)
		}
	}
	// Shape token full position satisfy nahi karta.
	if p.ShapeToken.State != "evidenced-shape" {
		t.Fatalf("shape token state %q", p.ShapeToken.State)
	}
	if p.ShapeToken.SatisfiesAt("position:other-user-data",
		map[string]string{"host": "127.0.0.1"}, time.Now().Unix()) {
		t.Fatalf("evidenced-shape full grant ban gaya, validate bina mana")
	}
	if p.ShapeToken.ExpiresAt <= time.Now().Unix() || p.ShapeToken.ProofRef == "" {
		t.Fatalf("shape token expiry/proofref gayab: %+v", p.ShapeToken)
	}
	// Recompute: shape candidate hop evidence nahi karta,
	// impact 0, full grant validate tak roka.
	rep, err := runChainLoop(chainLoopInput{RunDir: t.TempDir(), Target: "127.0.0.1",
		Phase: "hunt", Candidates: []core.Candidate{cand},
		Inventory: e.inv, Sessions: 2})
	if err != nil {
		t.Fatalf("chain loop err %v", err)
	}
	if rep.ImpactClaimed != 0 {
		t.Fatalf("impact claimed %d, want 0", rep.ImpactClaimed)
	}
	for _, hr := range rep.Hosts {
		for _, res := range hr.Results {
			if res.ChainID == "chain.cors-cred" &&
				res.HopStates["credentialed-read-proof"] == "evidenced" {
				t.Fatalf("shape candidate ne full hop evidence kar diya")
			}
		}
	}
}

func TestNext142ReserveSpendExactCapTable(t *testing.T) {
	caps := map[string]int{}
	total := 0
	for _, s := range chainHopSlots142 {
		if s.Kind == "mapped" {
			caps[s.ChainID+"/"+s.StepID] = s.Cap
			total += s.Cap
		}
	}
	want := map[string]int{
		"chain.cors-cred/credentialed-read-proof": 4,
		"chain.jwt-session/header-injection":      6,
		"chain.upload-xss/stored-xss":             3,
		"chain.cache-xss/poison-xss":              6,
		"chain.secret-api/api-position":           4,
		"chain.redirect-oauth/oauth-code":         4,
		"chain.subdomain-cookie/cookie-scope":     2,
		"chain.proto-pollution/dom-xss-shape":     24,
		"chain.sqli-auth/validate-data-position":  24,
	}
	aBatch := 0
	for k, v := range want {
		if caps[k] != v {
			t.Fatalf("cap %s=%d, want %d", k, caps[k], v)
		}
		if v != 24 {
			aBatch += v
		}
	}
	if aBatch != 29 || total != 77 {
		t.Fatalf("A-batch %d kul mapped %d, want 29/77", aBatch, total)
	}
	// Reserve 354 me 1-host adhiktam 77, 277 unspendable sach.
	if 354-total != 277 {
		t.Fatalf("unspendable hisaab %d, want 277", 354-total)
	}
	// Loop budget per-hop cap se bandha: cors budget 4 hi milega.
	var budgets []int
	hop := chainNextHop{ChainID: "chain.cors-cred", StepID: "credentialed-read-proof",
		Hunter: "H01", State: "hypothesised", PayoffRank: 1,
		Endpoint: "http://127.0.0.1/api/me", Method: "GET"}
	initial := chainLoopReport{Phase: "hunt", Hosts: []chainHostReport{{Host: "127.0.0.1", NextHops: []chainNextHop{hop}}}}
	rep := runChainGenerations(chainGenerationInput{
		RunDir: t.TempDir(), Reserve: 354, MaxGenerations: 3, PerHopCap: 24,
		Approved: map[string]bool{"payloads": true}, Initial: initial,
		Execute: func(h chainGenerationHop, budget int) chainGenerationProbe {
			budgets = append(budgets, budget)
			return chainGenerationProbe{Probes: budget, Outcome: "probed-clean", Reason: "cap twin"}
		},
		Recompute: func(c []core.Candidate) chainLoopReport { return initial },
	})
	if len(budgets) != 1 || budgets[0] != 4 || rep.ReserveSpent != 4 || rep.ReserveLeft != 350 {
		t.Fatalf("budget %v spent %d left %d, want [4]/4/350", budgets, rep.ReserveSpent, rep.ReserveLeft)
	}
}

// TestNext142ReserveFloorProductionShape band-verify F3/I3 fix
// proof: reserve floor synthetic haath-likhi hypothesis se
// nahi, asal production raaste se banta hai --
// (1) hunt-start: inventory -> generateDefaultHypotheses
// (main.go computeBudgetPlan wahi hyps) -> AllocateBudget
// budgetRunnerSpecs (production cap, kul 3600); generation
// marking chain-entry surface (upload/redirect/auth route +
// pattern chain link) par ChainEntry flag + canonical family
// lagaye, floor exact 77.
// (2) chain-source: chainHypothesisFor flag+step-family
// lagaye, akeli chain hypothesis par bhi floor 77.
// (3) negative control: bina chain-entry surface reserve 0.
// (4) authz+chain-entry shape: reserve 354, 1-host adhiktam
// 77, unspendable 277 named hisaab.
// (5) pattern oauth surface: pattern hypothesis bhi
// ChainEntry marked, reserve authz target 354.
func TestNext142ReserveFloorProductionShape(t *testing.T) {
	uploadEP := discovery.Endpoint{Method: "GET", Path: "/upload",
		URL:   "http://127.0.0.1/upload",
		Forms: []discovery.Form{{Action: "/upload", Method: "POST", Inputs: []string{"avatar"}}}}
	redirectEP := discovery.Endpoint{Method: "GET", Path: "/login",
		URL: "http://127.0.0.1/login", Params: []string{"next"}}
	loginEP := discovery.Endpoint{Method: "GET", Path: "/login",
		URL: "http://127.0.0.1/login", Params: []string{"username"}}
	planFor := func(eps ...discovery.Endpoint) ([]planner.Hypothesis, planner.BudgetPlan) {
		hyps := generateDefaultHypotheses(discovery.Inventory{
			Target: "127.0.0.1", Endpoints: eps})
		return hyps, planner.AllocateBudget(hyps, budgetRunnerSpecs())
	}
	// (1) Teenon chain-entry surface ek saath, authz/logic/
	// api/race class 0 -- floor hi ekmatra wajah.
	hyps, plan := planFor(uploadEP, redirectEP, loginEP)
	fams := map[string]bool{}
	marked := 0
	for _, h := range hyps {
		switch h.Class {
		case planner.ClassAuthz, planner.ClassLogic,
			planner.ClassAPISurface, planner.ClassRace:
			t.Fatalf("production shape me %s class ghus gayi, floor wajah saaf nahi: %+v", h.Class, h)
		}
		if h.ChainEntry {
			marked++
		}
		for _, f := range h.Families {
			fams[f] = true
		}
	}
	for _, want := range []string{"file-upload", "oauth-redirect", "session",
		"upload", "oauth"} {
		if !fams[want] {
			t.Fatalf("family %q gayab, families=%v hyps=%+v", want, fams, hyps)
		}
	}
	t.Logf("hunt-start production: hyps=%d marked=%d families=%v total=%d reserve=%d reason=%s",
		len(hyps), marked, fams, plan.Total, plan.Reserve, plan.ReserveReason)
	if marked == 0 {
		t.Fatalf("generation marking 0: koi hypothesis ChainEntry nahi, demand wired-dead")
	}
	if plan.Total != 3600 || plan.Reserve != 77 {
		t.Fatalf("kul/reserve %d/%d, want 3600/77 floor exact (reason %s)",
			plan.Total, plan.Reserve, plan.ReserveReason)
	}
	sum := plan.Reserve
	for _, a := range plan.Allocations {
		sum += a.Lease
	}
	if sum != 3600 {
		t.Fatalf("leases+reserve=%d, want 3600", sum)
	}
	if !strings.Contains(plan.ReserveReason, "floor 77") ||
		!strings.Contains(plan.ReserveReason, "chain-entry") {
		t.Fatalf("reserve wajah named nahi: %s", plan.ReserveReason)
	}
	// Har surface akeli bhi demand bane (marking ek-ek).
	for name, ep := range map[string]discovery.Endpoint{
		"upload": uploadEP, "redirect": redirectEP, "login": loginEP} {
		_, p := planFor(ep)
		t.Logf("surface %s akeli: total=%d reserve=%d", name, p.Total, p.Reserve)
		if p.Total != 3600 || p.Reserve != 77 {
			t.Fatalf("surface %s akeli kul/reserve %d/%d, want 3600/77 (%s)",
				name, p.Total, p.Reserve, p.ReserveReason)
		}
	}
	// (3) Negative control: sirf search surface, chain-entry
	// signal 0 -- reserve 0, floor har hunt me nahi lagta.
	_, neg := planFor(discovery.Endpoint{Method: "GET", Path: "/search",
		URL: "http://127.0.0.1/search", Params: []string{"q"}})
	t.Logf("negative control search-only: total=%d reserve=%d reason=%s",
		neg.Total, neg.Reserve, neg.ReserveReason)
	if neg.Reserve != 0 {
		t.Fatalf("negative control reserve %d, want 0 (%s)", neg.Reserve, neg.ReserveReason)
	}
	// (2) chainHypothesisFor: A-batch 7 hop flag+family exact.
	// Impact naam chains_wave9.go ke asal chain def se.
	aBatch := []struct{ chain, step, family, impact string }{
		{"chain.cors-cred", "credentialed-read-proof", "cors", "authenticated-data-read"},
		{"chain.jwt-session", "header-injection", "jwt", "account-takeover"},
		{"chain.upload-xss", "stored-xss", "upload", "stored-xss"},
		{"chain.cache-xss", "poison-xss", "cache", "stored-xss"},
		{"chain.secret-api", "api-position", "secret", "api-auth-exposure"},
		{"chain.redirect-oauth", "oauth-code", "oauth", "account-takeover"},
		{"chain.subdomain-cookie", "cookie-scope", "cookie", "session-hijack-position"},
	}
	for _, tc := range aBatch {
		hyp := chainHypothesisFor("127.0.0.1",
			hunters.Chain{ID: tc.chain, Impact: tc.impact},
			hunters.ChainStep{ID: tc.step, Hunter: "H01"},
			hunters.ChainStep{ID: "prev", Grants: []string{"position:auth"}},
			chainEvidencePoint{Endpoint: "http://127.0.0.1/api/me", ProofRef: "proof-1"})
		if !hyp.ChainEntry {
			t.Fatalf("%s/%s ChainEntry flag nahi laga: %+v", tc.chain, tc.step, hyp)
		}
		if len(hyp.Families) != 1 || hyp.Families[0] != tc.family {
			t.Fatalf("%s/%s families %v, want [%s]", tc.chain, tc.step, hyp.Families, tc.family)
		}
	}
	// Akeli chain-source hypothesis allocator me floor de.
	chainHyp := chainHypothesisFor("127.0.0.1",
		hunters.Chain{ID: "chain.cors-cred", Impact: "authenticated-data-read"},
		hunters.ChainStep{ID: "credentialed-read-proof", Hunter: "H01"},
		hunters.ChainStep{ID: "prev", Grants: []string{"position:auth"}},
		chainEvidencePoint{Endpoint: "http://127.0.0.1/api/me", ProofRef: "proof-1"})
	chainPlan := planner.AllocateBudget(
		[]planner.Hypothesis{chainHyp}, budgetRunnerSpecs())
	t.Logf("chain-source akeli: total=%d reserve=%d reason=%s",
		chainPlan.Total, chainPlan.Reserve, chainPlan.ReserveReason)
	if chainPlan.Total != 3600 || chainPlan.Reserve != 77 {
		t.Fatalf("chain-source kul/reserve %d/%d, want 3600/77",
			chainPlan.Total, chainPlan.Reserve)
	}
	// (4) Authz + chain-entry + search production shape:
	// target 360, trim floor jod reserve exact 354 is shape
	// par (har shape me 354 vaada nahi, trim value par hai),
	// 1-host adhiktam 77, unspendable 277 named.
	_, authzPlan := planFor(
		discovery.Endpoint{Method: "GET", Path: "/orders",
			URL: "http://127.0.0.1/orders", Params: []string{"order_id"}},
		discovery.Endpoint{Method: "GET", Path: "/search",
			URL: "http://127.0.0.1/search", Params: []string{"q"}},
		uploadEP, redirectEP, loginEP)
	t.Logf("authz+chain-entry: total=%d reserve=%d reason=%s",
		authzPlan.Total, authzPlan.Reserve, authzPlan.ReserveReason)
	if authzPlan.Total != 3600 || authzPlan.Reserve != 354 {
		t.Fatalf("authz shape kul/reserve %d/%d, want 3600/354",
			authzPlan.Total, authzPlan.Reserve)
	}
	if authzPlan.Reserve-77 != 277 {
		t.Fatalf("unspendable %d, want 277 named (354-77)", authzPlan.Reserve-77)
	}
	// (5) Pattern oauth surface: pattern hypothesis ChainEntry
	// marked + oauth family, reserve authz target 360 trim
	// jod exact 355 is shape par (354 har shape vaada nahi).
	patHyps, patPlan := planFor(discovery.Endpoint{
		Method: "GET", Path: "/oauth/authorize",
		URL: "http://127.0.0.1/oauth/authorize", Params: []string{"redirect_uri"}})
	patMarked := false
	for _, h := range patHyps {
		t.Logf("pattern shape hyp: class=%s param=%s families=%v chain_entry=%v pattern=%s",
			h.Class, h.Param, h.Families, h.ChainEntry, h.PatternID)
		if h.PatternID != "" && h.ChainEntry {
			patMarked = true
		}
	}
	t.Logf("pattern oauth: total=%d reserve=%d reason=%s",
		patPlan.Total, patPlan.Reserve, patPlan.ReserveReason)
	if !patMarked {
		t.Fatalf("pattern hypothesis ChainEntry marked nahi: %+v", patHyps)
	}
	if patPlan.Total != 3600 || patPlan.Reserve != 355 {
		t.Fatalf("pattern shape kul/reserve %d/%d, want 3600/355",
			patPlan.Total, patPlan.Reserve)
	}
}
