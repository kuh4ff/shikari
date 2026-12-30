package patterns

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// NEXT145 schema extension + P16-P20 extra negative tests.
// Twin proof approve nahi maangta -- loopback lab hai;
// live chalana runner + approve gate ka kaam hai, farak
// yahi named hai. Bina approve live runner ran 0 gate
// regression suite me alag sabit hai.

func patternByID(t *testing.T, id string) Pattern {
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

func parseOne(p Pattern) error {
	data, _ := json.Marshal(libraryFile{Version: 1, Source: "test", Patterns: []Pattern{p}})
	_, err := Parse(data)
	return err
}

// TestNext145LoaderRejectsBadExtension: design 2.7 har
// niyam load-fail case ke saath.
func TestNext145LoaderRejectsBadExtension(t *testing.T) {
	p16 := patternByID(t, "pat.ssrf-redirect-to-marker")
	p17 := patternByID(t, "pat.proto-pollution-json-merge")
	p18 := patternByID(t, "pat.xxe-external-entity-marker")
	p19 := patternByID(t, "pat.stored-xss-profile-field")
	p20 := patternByID(t, "pat.race-coupon-double-redeem")
	cases := map[string]func() Pattern{
		"method-DELETE": func() Pattern { p := p18; p.Probe.Method = "DELETE"; return p },
		"method-ajnabi": func() Pattern { p := p18; p.Probe.Method = "TRACE"; return p },
		"body-bina-content-type": func() Pattern {
			p := p18
			p.Probe.ContentType = ""
			return p
		},
		"content-type-allowlist-bahar": func() Pattern {
			p := p18
			p.Probe.ContentType = "text/plain"
			return p
		},
		"body-4kb-se-bada": func() Pattern {
			p := p18
			p.Probe.Body = strings.Repeat("x", 4097)
			return p
		},
		"ajnabi-placeholder": func() Pattern {
			p := p16
			p.Probe.ProbeValue = "{{secret}}/x"
			return p
		},
		"purani-cb-spelling": func() Pattern {
			p := p19
			p.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence...)
			p.Probe.Sequence[0].PathSuffix = "/{cb}"
			return p
		},
		"file-body": func() Pattern {
			p := p18
			p.Probe.Body = "<!ENTITY x SYSTEM \"file:///etc/passwd\">"
			return p
		},
		"private-ip-literal": func() Pattern {
			p := p16
			p.Probe.ProbeValue = "http://10.0.0.5/admin"
			return p
		},
		"metadata-host": func() Pattern {
			p := p16
			p.Probe.ProbeValue = "http://metadata.google.internal/"
			return p
		},
		"oast-url-bina-oast-signal": func() Pattern {
			p := p16
			p.Probe.SignalKind = "body-contains"
			p.Probe.Signal = "x"
			return p
		},
		"oast-signal-bina-oast-url": func() Pattern {
			p := p16
			p.Probe.ProbeValue = "{{twin_base}}/allowed/redirect?to=https://allowed.example/"
			return p
		},
		"requires-oast-mismatch": func() Pattern {
			p := p16
			p.RequiresOAST = false
			return p
		},
		"sequence-5-se-bada": func() Pattern {
			p := p17
			p.Probe.Sequence = append(append([]ProbeStep{}, p.Probe.Sequence...),
				ProbeStep{Role: "revert", Method: "POST"},
				ProbeStep{Role: "revert", Method: "POST"},
				ProbeStep{Role: "revert", Method: "POST"})
			return p
		},
		"signalon-do": func() Pattern {
			p := p17
			p.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence...)
			p.Probe.Sequence[0].SignalOn = true
			return p
		},
		"signalon-zero": func() Pattern {
			p := p17
			p.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence...)
			p.Probe.Sequence[1].SignalOn = false
			return p
		},
		"role-kram-ulta": func() Pattern {
			p := p17
			p.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence...)
			p.Probe.Sequence[0], p.Probe.Sequence[2] = p.Probe.Sequence[2], p.Probe.Sequence[0]
			return p
		},
		"write-bina-revert": func() Pattern {
			p := p19
			p.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence[:2]...)
			return p
		},
		"parallel-seema-bahar": func() Pattern {
			p := p20
			par := *p.Probe.Parallel
			par.Count = 21
			p.Probe.Parallel = &par
			return p
		},
		"parallel-signal-probe-step": func() Pattern {
			p := p20
			p.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence...)
			p.Probe.Sequence[0].SignalOn = true
			p.Probe.Sequence[1].SignalOn = false
			return p
		},
		"parallel-plus-oast": func() Pattern {
			p := p20
			p.Probe.SignalKind = "oast-hit"
			p.Probe.Signal = "http"
			p.RequiresOAST = true
			p.Approve = []string{"race", "write", "payloads"}
			p.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence...)
			p.Probe.Sequence[0].Body = "{\"coupon_code\":\"{{oast_url}}\"}"
			p.Probe.Sequence[1].SignalOn = false
			return p
		},
		"exploit-approve": func() Pattern {
			p := p16
			p.Approve = []string{"payloads", "exploit"}
			return p
		},
		"ajnabi-approve": func() Pattern {
			p := p16
			p.Approve = []string{"payloads", "ajnabi"}
			return p
		},
		"approve-minimum-se-kam": func() Pattern {
			p := p20
			p.Approve = []string{"write"}
			return p
		},
		"requires-session-ajnabi": func() Pattern {
			p := p17
			p.RequiresSession = "sab"
			return p
		},
		"authorization-naya-token": func() Pattern {
			p := p16
			p.Probe.HeaderName = "Authorization"
			p.Probe.HeaderValue = "Bearer naya-static"
			p.Probe.ControlHeaderValue = "Bearer control"
			return p
		},
	}
	rejected := 0
	for name, fn := range cases {
		if err := parseOne(fn()); err == nil {
			t.Errorf("%s: loader ne roka nahi -- validator niyam toota", name)
		} else {
			rejected++
			t.Logf("%s roka gaya: %v", name, err)
		}
	}
	if rejected != len(cases) {
		t.Fatalf("rejected %d/%d", rejected, len(cases))
	}
	// Purani JSON entry bina naye field ke load hoti rahe
	// (additive omitempty saboot).
	old := patternByID(t, "pat.oauth-redirect-prefix")
	if err := parseOne(old); err != nil {
		t.Fatalf("purani entry load fail: %v", err)
	}
}

// TestNext145ApproveDerivedMinimum: design 2.6 table har
// row code se.
func TestNext145ApproveDerivedMinimum(t *testing.T) {
	want := map[string]string{
		"pat.ssrf-redirect-to-marker":    "payloads",
		"pat.proto-pollution-json-merge": "write",
		"pat.xxe-external-entity-marker": "payloads",
		"pat.stored-xss-profile-field":   "write",
		"pat.race-coupon-double-redeem":  "race+write",
		"pat.graphql-node-idor":          "graphql",
		"pat.oauth-redirect-prefix":      "",
	}
	for id, w := range want {
		got := strings.Join(DerivedApproveMinimum(patternByID(t, id)), "+")
		if got != w {
			t.Errorf("%s derived minimum %q want %q", id, got, w)
		}
	}
	// P17 approve payloads+write superset hai (derived
	// write), pattern gate ghata nahi sakta par badha
	// sakta hai.
	p17 := patternByID(t, "pat.proto-pollution-json-merge")
	if strings.Join(p17.Approve, "+") != "payloads+write" {
		t.Errorf("P17 approve %v", p17.Approve)
	}
}

// TestNext145PredicateDerivationStrict: chaar predicate
// positive + aadhi-shart negative.
func TestNext145PredicateDerivationStrict(t *testing.T) {
	if len(KnownPredicates) != 18 {
		t.Fatalf("predicates=%d want 18 (baseline 14 + 4)", len(KnownPredicates))
	}
	cases := []struct {
		name string
		s    Surface
		pred string
		want bool
	}{
		{"json-merge positive", Surface{Method: "POST", Path: "/api/profile/merge", JSONFields: []string{"profile"}}, "endpoint:json-merge", true},
		{"GET+JSON json-merge nahi", Surface{Method: "GET", Path: "/api/profile", JSONFields: []string{"profile"}}, "endpoint:json-merge", false},
		{"POST bina JSON field json-merge nahi", Surface{Method: "POST", Path: "/api/profile/merge"}, "endpoint:json-merge", false},
		{"xml suffix", Surface{Method: "POST", Path: "/api/import.xml"}, "endpoint:xml", true},
		{"xml segment", Surface{Method: "POST", Path: "/api/xml/import"}, "endpoint:xml", true},
		{"xml content-type", Surface{Method: "POST", Path: "/api/import", ContentTypes: []string{"application/xml"}}, "endpoint:xml", true},
		{"param xml akela xml nahi", Surface{Method: "POST", Path: "/api/import", Params: []string{"xml"}}, "endpoint:xml", false},
		{"stored positive form", Surface{Method: "POST", Path: "/profile", FormFields: []string{"display_name"}}, "endpoint:stored-input", true},
		{"stored positive json", Surface{Method: "PUT", Path: "/api/profile", JSONFields: []string{"bio"}}, "endpoint:stored-input", true},
		{"POST bina stored field stored nahi", Surface{Method: "POST", Path: "/api/profile", JSONFields: []string{"age"}}, "endpoint:stored-input", false},
		{"GET stored field stored nahi", Surface{Method: "GET", Path: "/profile", FormFields: []string{"display_name"}}, "endpoint:stored-input", false},
		{"state-changing POST", Surface{Method: "POST", Path: "/coupon/redeem"}, "endpoint:state-changing", true},
		{"state-changing GET nahi", Surface{Method: "GET", Path: "/coupon/redeem"}, "endpoint:state-changing", false},
	}
	for _, c := range cases {
		if got := Predicates(c.s)[c.pred]; got != c.want {
			t.Errorf("%s: %s=%v want %v", c.name, c.pred, got, c.want)
		}
	}
	// P20 coupon param gate: state-changing akela kaafi
	// nahi, coupon param surface par lazmi.
	lib, _ := Load()
	m := MatchPatterns(lib, Surface{Method: "POST", Path: "/coupon/redeem", Params: []string{"amount"}})
	for _, mm := range m {
		if mm.Pattern.ID == "pat.race-coupon-double-redeem" {
			t.Errorf("bina coupon param P20 match ho gaya -- spray")
		}
	}
	m = MatchPatterns(lib, Surface{Method: "POST", Path: "/coupon/redeem", Params: []string{"coupon_code"}})
	found := false
	for _, mm := range m {
		if mm.Pattern.ID == "pat.race-coupon-double-redeem" {
			found = true
			if !strings.Contains(mm.Wajah, "approve: race+write") ||
				!strings.Contains(mm.Wajah, "session: one") ||
				!strings.Contains(mm.Wajah, "dedup honest") {
				t.Errorf("P20 wajah approve/session/dedup named nahi: %s", mm.Wajah)
			}
		}
	}
	if !found {
		t.Errorf("coupon surface par P20 match nahi hua")
	}
}

// TestNext145SequenceCellIsolation: probe/control cb,
// jar, OAST token alag; ek cell ka state dusra na khaye.
func TestNext145SequenceCellIsolation(t *testing.T) {
	vulnSrv := httptest.NewServer(twinMux(true))
	defer vulnSrv.Close()
	cleanSrv := httptest.NewServer(twinMux(false))
	defer cleanSrv.Close()
	env, sink := oastSink(t)
	defer sink.Close()
	// P20: ek hi twin par probe ledger>=2, control
	// sequential entries 1 -- cb isolation bina control
	// probe ka ledger kha jata.
	p20 := patternByID(t, "pat.race-coupon-double-redeem")
	probe, control, err := ProbeTwinEnv(context.Background(), vulnSrv.URL, p20, env)
	if err != nil {
		t.Fatal(err)
	}
	if !probe.Signal || control.Signal {
		t.Fatalf("P20 isolation probe signal=%v control signal=%v", probe.Signal, control.Signal)
	}
	// Dusri baar bhi proven -- fresh cb har cell.
	tp, err := ProveOnTwinsEnv(context.Background(), vulnSrv.URL, cleanSrv.URL, p20, env)
	if err != nil || !tp.Proven {
		t.Fatalf("P20 dusri baar proven nahi: %+v err=%v", tp, err)
	}
	// P16 OAST token isolation: control token hit 0.
	p16 := patternByID(t, "pat.ssrf-redirect-to-marker")
	probe, control, err = ProbeTwinEnv(context.Background(), vulnSrv.URL, p16, env)
	if err != nil {
		t.Fatal(err)
	}
	if !probe.Signal || control.Signal {
		t.Fatalf("P16 token isolation probe=%v control=%v note=%s", probe.Signal, control.Signal, control.Note)
	}
	t.Logf("isolation: P20 probe/control alag cb, P16 probe note=%s control note=%s", probe.Note, control.Note)
}

// TestNext145P16RedirectFollowOASTHit: direct-oast extra
// negative hit 0 dono par, clean redirect rukta hai.
func TestNext145P16RedirectFollowOASTHit(t *testing.T) {
	vulnSrv := httptest.NewServer(twinMux(true))
	defer vulnSrv.Close()
	cleanSrv := httptest.NewServer(twinMux(false))
	defer cleanSrv.Close()
	env, sink := oastSink(t)
	defer sink.Close()
	p := patternByID(t, "pat.ssrf-redirect-to-marker")
	tp, err := ProveOnTwinsEnv(context.Background(), vulnSrv.URL, cleanSrv.URL, p, env)
	if err != nil || !tp.Proven {
		t.Fatalf("P16 proven nahi: %+v err=%v", tp, err)
	}
	// Extra negative: seedha {{oast_url}} dono twin reject.
	direct := p
	direct.Probe.ProbeValue = "{{oast_url}}"
	for name, base := range map[string]string{"vuln": vulnSrv.URL, "clean": cleanSrv.URL} {
		probe, _, err := ProbeTwinEnv(context.Background(), base, direct, env)
		if err != nil {
			t.Fatal(err)
		}
		if probe.Signal {
			t.Errorf("direct-oast %s twin par hit -- root cause redirect-follow sabit nahi", name)
		}
	}
	t.Logf("P16 proven, direct-oast extra negative hit 0 dono par")
}

func doHTTP(t *testing.T, method, url, ct, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestNext145P17ProtoPollutionVerifyStepOnly: probe
// response marker signal nahi, naye object verify hi
// signal; revert ke baad marker saaf. Twin MODEL named.
func TestNext145P17ProtoPollutionVerifyStepOnly(t *testing.T) {
	vulnSrv := httptest.NewServer(twinMux(true))
	defer vulnSrv.Close()
	cleanSrv := httptest.NewServer(twinMux(false))
	defer cleanSrv.Close()
	p := patternByID(t, "pat.proto-pollution-json-merge")
	if !strings.Contains(p.RootCause, "MODEL") {
		t.Fatalf("P17 model named nahi root-cause me")
	}
	tp, err := ProveOnTwins(context.Background(), vulnSrv.URL, cleanSrv.URL, p)
	if err != nil || !tp.Proven {
		t.Fatalf("P17 proven nahi: %+v err=%v", tp, err)
	}
	// Manual: merge -> defaults signal, revert -> saaf.
	cb := "cb-manual17"
	_, resp := doHTTP(t, "POST", vulnSrv.URL+"/api/profile/merge/"+cb, "application/json",
		`{"profile":{"__proto__":{"shikariMarker":"polluted-marker"}}}`)
	if !strings.Contains(resp, "polluted-marker") {
		t.Logf("probe response echo nahi (signal verify par hi hai): %s", resp)
	}
	_, defaults := doHTTP(t, "GET", vulnSrv.URL+"/api/profile/defaults/"+cb, "", "")
	if !strings.Contains(defaults, "shikariMarker=polluted-marker") {
		t.Fatalf("verify naye object me marker nahi: %s", defaults)
	}
	doHTTP(t, "POST", vulnSrv.URL+"/api/profile/merge/"+cb, "application/json",
		`{"profile":{"__proto__":{"shikariMarker":""}}}`)
	_, defaults = doHTTP(t, "GET", vulnSrv.URL+"/api/profile/defaults/"+cb, "", "")
	if strings.Contains(defaults, "polluted-marker") {
		t.Fatalf("revert ke baad marker saaf nahi: %s", defaults)
	}
	// Clean twin par wahi sequence marker 0.
	doHTTP(t, "POST", cleanSrv.URL+"/api/profile/merge/"+cb, "application/json",
		`{"profile":{"__proto__":{"shikariMarker":"polluted-marker"}}}`)
	_, defaults = doHTTP(t, "GET", cleanSrv.URL+"/api/profile/defaults/"+cb, "", "")
	if strings.Contains(defaults, "polluted-marker") {
		t.Fatalf("clean twin pollution: %s", defaults)
	}
}

// TestNext145P18XXEExternalEntityOASTHit: internal entity
// control hit 0 parse safal, bina-DOCTYPE hit 0, loopback
// guard. Twin MODEL named.
func TestNext145P18XXEExternalEntityOASTHit(t *testing.T) {
	vulnSrv := httptest.NewServer(twinMux(true))
	defer vulnSrv.Close()
	cleanSrv := httptest.NewServer(twinMux(false))
	defer cleanSrv.Close()
	env, sink := oastSink(t)
	defer sink.Close()
	p := patternByID(t, "pat.xxe-external-entity-marker")
	if !strings.Contains(p.RootCause, "MODEL") {
		t.Fatalf("P18 model named nahi root-cause me")
	}
	tp, err := ProveOnTwinsEnv(context.Background(), vulnSrv.URL, cleanSrv.URL, p, env)
	if err != nil || !tp.Proven {
		t.Fatalf("P18 proven nahi: %+v err=%v", tp, err)
	}
	// Bina-DOCTYPE XML dono par parse safal hit 0 (sink
	// token is test ke paas nahi, parse jawab saboot hai).
	for _, base := range []string{vulnSrv.URL, cleanSrv.URL} {
		_, resp := doHTTP(t, "POST", base+"/api/xml/import/cb-manual18", "application/xml",
			`<?xml version="1.0"?><root>control-value</root>`)
		if !strings.Contains(resp, "parsed-ok") {
			t.Errorf("bina-DOCTYPE parse safal nahi: %s", resp)
		}
		_, resp = doHTTP(t, "POST", base+"/api/xml/import/cb-manual18", "application/xml",
			`<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe "control-value">]><root>&xxe;</root>`)
		if strings.Contains(resp, "entity-resolved") {
			t.Errorf("internal entity control resolve ho gaya: %s", resp)
		}
	}
	// Loopback guard: non-loopback SYSTEM vuln par bhi 403.
	status, _ := doHTTP(t, "POST", vulnSrv.URL+"/api/xml/import/cb-manual18", "application/xml",
		`<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "https://example.com/x">]><root>&xxe;</root>`)
	if status != http.StatusForbidden {
		t.Fatalf("loopback guard status=%d want 403", status)
	}
}

// TestNext145P19StoredMarkerSecondViewRaw: edit-view
// gin-ti me nahi, clean encoded, revert saaf.
func TestNext145P19StoredMarkerSecondViewRaw(t *testing.T) {
	vulnSrv := httptest.NewServer(twinMux(true))
	defer vulnSrv.Close()
	cleanSrv := httptest.NewServer(twinMux(false))
	defer cleanSrv.Close()
	p := patternByID(t, "pat.stored-xss-profile-field")
	tp, err := ProveOnTwins(context.Background(), vulnSrv.URL, cleanSrv.URL, p)
	if err != nil || !tp.Proven {
		t.Fatalf("P19 proven nahi: %+v err=%v", tp, err)
	}
	cb := "cb-manual19"
	marker := "<shikari-marker>stored</shikari-marker>"
	doHTTP(t, "POST", cleanSrv.URL+"/profile/"+cb, "application/x-www-form-urlencoded",
		"display_name="+marker)
	_, view := doHTTP(t, "GET", cleanSrv.URL+"/profile/"+cb+"/view", "", "")
	if strings.Contains(view, marker) {
		t.Fatalf("clean dusri view raw: %s", view)
	}
	_, edit := doHTTP(t, "GET", cleanSrv.URL+"/profile/"+cb+"/edit", "", "")
	if !strings.Contains(edit, marker) {
		t.Logf("edit-view raw nahi (extra negative shape alag): %s", edit)
	}
	// Edit-view raw signal gin-ti me nahi: clean probe
	// signal false upar ProveOnTwins me sabit hai.
	doHTTP(t, "POST", vulnSrv.URL+"/profile/"+cb, "application/x-www-form-urlencoded",
		"display_name="+marker)
	doHTTP(t, "POST", vulnSrv.URL+"/profile/"+cb, "application/x-www-form-urlencoded",
		"display_name=")
	_, view = doHTTP(t, "GET", vulnSrv.URL+"/profile/"+cb+"/view", "", "")
	if strings.Contains(view, marker) {
		t.Fatalf("revert ke baad marker saaf nahi: %s", view)
	}
}

// TestNext145P20RaceLedgerDoubleEntry: sequential control
// entries 1, clean parallel entries 1, ajnabi coupon
// entries 0; -race ke saath chalega.
func TestNext145P20RaceLedgerDoubleEntry(t *testing.T) {
	vulnSrv := httptest.NewServer(twinMux(true))
	defer vulnSrv.Close()
	cleanSrv := httptest.NewServer(twinMux(false))
	defer cleanSrv.Close()
	p := patternByID(t, "pat.race-coupon-double-redeem")
	tp, err := ProveOnTwins(context.Background(), vulnSrv.URL, cleanSrv.URL, p)
	if err != nil || !tp.Proven {
		t.Fatalf("P20 proven nahi: %+v err=%v", tp, err)
	}
	if !strings.Contains(p.BenignControl, "SEQUENTIAL") {
		t.Fatalf("P20 BenignControl me sequential saaf nahi")
	}
	// Ajnabi coupon parallel par bhi ledger 0: probe body
	// badal kar wahi sequence.
	unknown := p
	unknown.Probe.Sequence = append([]ProbeStep{}, p.Probe.Sequence...)
	unknown.Probe.Sequence[0].Body = `{"coupon_code":"AJNABI-COUPON"}`
	unknown.Probe.Sequence[0].ControlBody = `{"coupon_code":"AJNABI-COUPON"}`
	probe, control, err := ProbeTwin(context.Background(), vulnSrv.URL, unknown)
	if err != nil {
		t.Fatal(err)
	}
	if probe.Signal || control.Signal {
		t.Fatalf("ajnabi coupon signal probe=%v control=%v -- race daava jhootha", probe.Signal, control.Signal)
	}
	// Idempotent extra negative: clean parallel dono 200
	// par ledger 1 (ProveOnTwins clean-probe saaf sabit).
	t.Logf("P20 proven; sequential control saaf, clean parallel saaf, ajnabi coupon entries 0")
}
