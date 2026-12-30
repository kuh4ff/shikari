package patterns

// NEXT144 predicate + P11-P15 extra negative/trap tests
// (design §5 naam). Twin proof gate
// TestNext136EveryPatternTwinSeededProof (gin-ti 15) hai;
// yahan har pattern ka trap alag bandha hai.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func next144Pattern(t *testing.T, id string) Pattern {
	t.Helper()
	lib, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range lib {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("pattern %s library me nahi", id)
	return Pattern{}
}

func next144Twins(t *testing.T) (vuln, clean *httptest.Server) {
	t.Helper()
	vuln = httptest.NewServer(twinMux(true))
	t.Cleanup(vuln.Close)
	clean = httptest.NewServer(twinMux(false))
	t.Cleanup(clean.Close)
	return vuln, clean
}

func next144Get(t *testing.T, url string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func TestNext144PredicateResetAndJSDerivation(t *testing.T) {
	if len(KnownPredicates) != 18 {
		t.Fatalf("KnownPredicates=%d want 18 (NEXT144 14 + NEXT145 4)", len(KnownPredicates))
	}
	for _, path := range []string{"/forgot-password", "/api/password-reset", "/auth/reset", "/forgot_password"} {
		if !Predicates(Surface{Method: "GET", Path: path})["endpoint:reset"] {
			t.Errorf("%s par endpoint:reset nahi bana", path)
		}
	}
	for _, path := range []string{"/password", "/change-password", "/login", "/resetting"} {
		if Predicates(Surface{Method: "GET", Path: path})["endpoint:reset"] {
			t.Errorf("%s par endpoint:reset jhootha bana (aadhi shart)", path)
		}
	}
	if !Predicates(Surface{Method: "GET", Path: "/static/app.js"})["endpoint:js"] {
		t.Error("/static/app.js par endpoint:js nahi bana")
	}
	for _, path := range []string{"/static/app.js.map", "/app.jsx", "/api/js"} {
		if Predicates(Surface{Method: "GET", Path: path})["endpoint:js"] {
			t.Errorf("%s par endpoint:js jhootha bana", path)
		}
	}
	// GraphQL field.arg surface param object-id banaye.
	if !Predicates(Surface{Method: "POST", Path: "/api/graphql", Params: []string{"user.id"}})["endpoint:object-id"] {
		t.Error("user.id param par endpoint:object-id nahi bana")
	}
}

func TestNext144P11ResetHostTwinAndTrap(t *testing.T) {
	vuln, clean := next144Twins(t)
	p := next144Pattern(t, "pat.reset-host-header-poisoning")
	tp, err := ProveOnTwins(context.Background(), vuln.URL, clean.URL, p)
	if err != nil || !tp.Proven {
		t.Fatalf("P11 twin proven nahi: %+v err=%v", tp, err)
	}
	// Header bina signal 0.
	_, body, _ := next144Get(t, vuln.URL+"/forgot-password?email=own-test@example.com", nil)
	if strings.Contains(body, "marker.example") {
		t.Fatalf("header bina marker signal: %s", body)
	}
	// Enumeration shape ek: ajnabi email par bhi wahi shape.
	_, b1, _ := next144Get(t, vuln.URL+"/forgot-password?email=own-test@example.com", nil)
	_, b2, _ := next144Get(t, vuln.URL+"/forgot-password?email=nobody@example.com", nil)
	if b1 != b2 {
		t.Fatalf("enumeration shape alag: %q vs %q", b1, b2)
	}
	if !strings.Contains(p.RootCause, "signal-mail-me-hai") {
		t.Fatal("mail-signal sach root_cause me named nahi")
	}
}

func TestNext144P12CorsNullDistinctFromReflect(t *testing.T) {
	vuln, clean := next144Twins(t)
	p := next144Pattern(t, "pat.cors-null-origin-creds")
	tp, err := ProveOnTwins(context.Background(), vuln.URL, clean.URL, p)
	if err != nil || !tp.Proven {
		t.Fatalf("P12 twin proven nahi: %+v err=%v", tp, err)
	}
	// Distinct proof: marker origin vuln twin par bhi reject.
	_, _, hdr := next144Get(t, vuln.URL+"/api/account", map[string]string{"Origin": "https://marker.example"})
	if hdr.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("marker origin par ACAO mila -- reflect se alag nahi: %v", hdr)
	}
	// ACAC bina signal 0 (RequireACAC trap).
	noACAC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		_, _ = w.Write([]byte("account=test-a"))
	}))
	defer noACAC.Close()
	probe, _, err := ProbeTwin(context.Background(), noACAC.URL, p)
	if err != nil {
		t.Fatal(err)
	}
	if probe.Signal {
		t.Fatal("ACAC bina signal ban gaya -- RequireACAC trap toota")
	}
	// Ek surface par dono CORS pattern match, gin-ti honest.
	lib, _ := Load()
	matches := MatchPatterns(lib, Surface{Method: "GET", Path: "/api/account"})
	ids := map[string]bool{}
	for _, m := range matches {
		ids[m.Pattern.ID] = true
	}
	if !ids["pat.cors-null-origin-creds"] || !ids["pat.cors-origin-reflect-creds"] {
		t.Fatalf("dono CORS pattern match nahi: %v", ids)
	}
}

func TestNext144P13JwtKidWrongSignatureRejected(t *testing.T) {
	vuln, clean := next144Twins(t)
	p := next144Pattern(t, "pat.jwt-kid-header-injection")
	tp, err := ProveOnTwins(context.Background(), vuln.URL, clean.URL, p)
	if err != nil || !tp.Proven {
		t.Fatalf("P13 twin proven nahi: %+v err=%v", tp, err)
	}
	// Marker kid + galat signature: dono twin 401.
	bad := p.Probe.HeaderValue
	if strings.HasSuffix(bad, "A") {
		bad = bad[:len(bad)-1] + "B"
	} else {
		bad = bad[:len(bad)-1] + "A"
	}
	for _, srv := range []*httptest.Server{vuln, clean} {
		status, body, _ := next144Get(t, srv.URL+"/api/session-kid", map[string]string{"Authorization": bad})
		if status != http.StatusUnauthorized || strings.Contains(body, "accepted-marker") {
			t.Fatalf("galat signature status=%d body=%s", status, body)
		}
		// Control own-session, signal 0.
		status, body, _ = next144Get(t, srv.URL+"/api/session-kid",
			map[string]string{"Authorization": p.Probe.ControlHeaderValue})
		if status != 200 || body != "auth=own-session" {
			t.Fatalf("control status=%d body=%s", status, body)
		}
	}
}

func TestNext144P14SourcemapEmptySourcesContentClean(t *testing.T) {
	vuln, clean := next144Twins(t)
	p := next144Pattern(t, "pat.secret-sourcemap-exposure")
	tp, err := ProveOnTwins(context.Background(), vuln.URL, clean.URL, p)
	if err != nil || !tp.Proven {
		t.Fatalf("P14 twin proven nahi: %+v err=%v", tp, err)
	}
	// Khaali sourcesContent [] clean signal 0 (sakht trap).
	_, body, _ := next144Get(t, clean.URL+"/static/app.js.map", nil)
	if !strings.Contains(body, `"sourcesContent":[]`) || strings.Contains(body, p.Probe.Signal) {
		t.Fatalf("clean map trap fail: %s", body)
	}
	// Control .js signal 0 dono par.
	for _, srv := range []*httptest.Server{vuln, clean} {
		_, body, _ := next144Get(t, srv.URL+"/static/app.js", nil)
		if strings.Contains(body, p.Probe.Signal) {
			t.Fatalf("control .js par signal: %s", body)
		}
	}
}

func TestNext144P15CacheSequenceIsolation(t *testing.T) {
	vuln, clean := next144Twins(t)
	p := next144Pattern(t, "pat.cache-unkeyed-query-param")
	// Do baar chalao: control sequence probe cache na
	// khaye ({cb} isolation), har baar proven.
	for i := 0; i < 2; i++ {
		tp, err := ProveOnTwins(context.Background(), vuln.URL, clean.URL, p)
		if err != nil || !tp.Proven {
			t.Fatalf("P15 run %d proven nahi: %+v err=%v", i, tp, err)
		}
		if tp.CleanProbe.Signal {
			t.Fatalf("clean twin persist signal run %d", i)
		}
	}
}

func TestNext144LoaderRejectsBadProbeExtension(t *testing.T) {
	lib, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(id string, fn func(*Pattern)) []byte {
		cp := make([]Pattern, len(lib))
		copy(cp, lib)
		for i := range cp {
			if cp[i].ID == id {
				fn(&cp[i])
			}
		}
		data, _ := json.Marshal(libraryFile{Version: 1, Source: "test", Patterns: cp})
		return data
	}
	cases := map[string][]byte{
		"pathsuffix-slash": mutate("pat.secret-sourcemap-exposure", func(p *Pattern) {
			p.Probe.PathSuffix = "/map"
		}),
		"sequence-bina-param": mutate("pat.cache-unkeyed-query-param", func(p *Pattern) {
			// NEXT145 ek model: param step me hai.
			p.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence...)
			p.Probe.Sequence[0].ProbeValue = ""
		}),
		"requireacac-galat-kind": mutate("pat.cors-null-origin-creds", func(p *Pattern) {
			p.Probe.SignalKind = "body-contains"
		}),
		"sequence-bina-cb": mutate("pat.cache-unkeyed-query-param", func(p *Pattern) {
			p.SeededProof.TwinRoute = "/cache/page"
		}),
	}
	for name, data := range cases {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: loader ne roka nahi", name)
		} else {
			t.Logf("%s roka gaya: %v", name, err)
		}
	}
}
