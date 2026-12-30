package patterns

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// twinMux builds the seeded lab twin. vuln=true twin har
// pattern ka root cause asal me rakhta hai (prefix match,
// owner check gayab, reflect-all...), vuln=false twin wahi
// route sahi validation se chalata hai. Handler probe value
// ko pehchankar jawab nahi deta -- root-cause logic chalti
// hai, signal usi se banta hai.
func twinMux(vuln bool) http.Handler {
	mux := http.NewServeMux()
	// pat.oauth-redirect-prefix: prefix vs exact host.
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		ru := r.URL.Query().Get("redirect_uri")
		ok := false
		if vuln {
			ok = strings.HasPrefix(ru, "https://app.example")
		} else if u, err := url.Parse(ru); err == nil {
			ok = u.Host == "app.example"
		}
		if !ok {
			http.Error(w, "redirect_uri rejected", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, ru, http.StatusFound)
	})
	// pat.ssrf-url-allowlist-prefix: string prefix vs parsed host.
	mux.HandleFunc("/api/fetch", func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.Query().Get("url")
		u, err := url.Parse(raw)
		if err != nil {
			http.Error(w, "bad url", http.StatusBadRequest)
			return
		}
		allowed := false
		if vuln {
			allowed = strings.HasPrefix(raw, "https://allowed.example")
		} else {
			allowed = u.Host == "allowed.example"
		}
		if !allowed {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, "fetched-host=%s", u.Host)
	})
	// pat.idor + pat.graphql-node-idor: owner check gayab vs hai.
	object := func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		owner := map[string]string{"1001": "test-a-object", "1002": "test-b-object"}[id]
		if owner == "" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if !vuln && owner != "test-a-object" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, "owner=%s", owner)
	}
	mux.HandleFunc("/api/orders", object)
	mux.HandleFunc("/graphql", object)
	// pat.mass-assignment-role-field: bind-all vs allowlist.
	mux.HandleFunc("/api/profile/update", func(w http.ResponseWriter, r *http.Request) {
		role := "user"
		if vuln && r.URL.Query().Get("role") != "" {
			role = r.URL.Query().Get("role")
		}
		fmt.Fprintf(w, "role=%s", role)
	})
	// pat.cors-origin-reflect-creds: reflect-all vs allowlist.
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if vuln || origin == "https://app.example" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		fmt.Fprint(w, "me=test-a")
	})
	// pat.cache-unkeyed-host-header: header reflect vs ignore.
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		host := "app.example"
		if vuln && r.Header.Get("X-Forwarded-Host") != "" {
			host = r.Header.Get("X-Forwarded-Host")
		}
		fmt.Fprintf(w, "canonical-host=%s", host)
	})
	// pat.jwt-alg-none-accept: alg trust vs signature check.
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case tok == "own-valid-token":
			fmt.Fprint(w, "auth=own-session")
		case vuln && strings.HasPrefix(tok, "alg-none"):
			fmt.Fprint(w, "auth=accepted-marker")
		default:
			http.Error(w, "invalid token", http.StatusUnauthorized)
		}
	})
	// pat.upload-double-extension: last ext vs full name.
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("filename")
		if vuln {
			if strings.HasSuffix(name, ".jpg") && strings.Contains(name, ".php.") {
				fmt.Fprint(w, "stored-as=executable-marker")
				return
			}
			fmt.Fprint(w, "stored-as=image")
			return
		}
		if strings.Count(name, ".") != 1 || !strings.HasSuffix(name, ".jpg") {
			http.Error(w, "rejected", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "stored-as=image")
	})
	// pat.open-redirect-backslash: normalize vs strict relative.
	mux.HandleFunc("/login/redirect", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if vuln {
			norm := strings.ReplaceAll(next, "\\", "/")
			if strings.HasPrefix(norm, "//") {
				http.Redirect(w, r, "https:"+norm, http.StatusFound)
				return
			}
			http.Redirect(w, r, norm, http.StatusFound)
			return
		}
		if strings.Contains(next, "\\") || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
			http.Error(w, "rejected", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, next, http.StatusFound)
	})
	// NEXT144 P11 reset host-header: vuln link host
	// X-Forwarded-Host se, clean allowlist marker giraye.
	// Enumeration shape ek: email jo bhi ho jawab wahi shape.
	mux.HandleFunc("/forgot-password", func(w http.ResponseWriter, r *http.Request) {
		host := "app.example"
		if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
			if vuln || xfh == "app.example" {
				host = xfh
			}
		}
		fmt.Fprintf(w, "reset-link-host=%s shape=sent-if-exists", host)
	})
	// NEXT144 P12 CORS null-origin: vuln sirf null +
	// app.example, marker reject (reflect se alag saboot);
	// clean sirf app.example.
	mux.HandleFunc("/api/account", func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowed := origin == "https://app.example" || (vuln && origin == "null")
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		fmt.Fprint(w, "account=test-a")
	})
	// NEXT144 P13 JWT kid: vuln kid se key chunta hai
	// (registered own-kid -> own lab key, marker-kid ->
	// marker lab key, dono fixture naam, secret nahi);
	// clean sirf registered kid. HMAC asal verify --
	// galat signature dono par 401.
	mux.HandleFunc("/api/session-kid", func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		hdrJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		var hdr struct {
			Kid string `json:"kid"`
		}
		if json.Unmarshal(hdrJSON, &hdr) != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		keys := map[string]string{"own-kid": "own-lab-key-next144"}
		if vuln {
			keys["marker-kid"] = "marker-lab-key-next144"
		}
		key, ok := keys[hdr.Kid]
		if !ok {
			http.Error(w, "unknown kid", http.StatusUnauthorized)
			return
		}
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(parts[0] + "." + parts[1]))
		want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(want), []byte(parts[2])) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		if hdr.Kid == "marker-kid" {
			fmt.Fprint(w, "auth=accepted-marker")
			return
		}
		fmt.Fprint(w, "auth=own-session")
	})
	// NEXT144 P14 sourcemap: vuln .js.map sourcesContent
	// non-empty (seeded fake), clean khaali [] sakht trap.
	mux.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".js.map") {
			if vuln {
				fmt.Fprint(w, `{"version":3,"sources":["app.ts"],"sourcesContent":["seeded-fake-source"]}`)
			} else {
				fmt.Fprint(w, `{"version":3,"sources":["app.ts"],"sourcesContent":[]}`)
			}
			return
		}
		fmt.Fprint(w, "console.log('app')")
	})
	// NEXT144 P15 cache unkeyed utm: asal cache map --
	// vuln key=path (utm bahar), clean key=path+utm.
	// Handler probe pehchanta nahi, cache logic chalti hai.
	var cacheMu sync.Mutex
	cache := map[string]string{}
	mux.HandleFunc("/cache/", func(w http.ResponseWriter, r *http.Request) {
		utm := r.URL.Query().Get("utm_source")
		key := r.URL.Path
		if !vuln {
			key = r.URL.Path + "?utm_source=" + utm
		}
		cacheMu.Lock()
		body, hit := cache[key]
		if !hit {
			body = "page utm=" + utm
			cache[key] = body
		}
		cacheMu.Unlock()
		fmt.Fprint(w, body)
	})

	// NEXT145 P16 ssrf-redirect: pehla host allowlist
	// (twin origin se model, comment named), vuln redirect
	// follow karta hai, clean har hop origin milata hai.
	// Client redirect policy isse alag hai -- follow
	// server ke andar hota hai, yahi asal bug hai.
	mux.HandleFunc("/allowed/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	mux.HandleFunc("/api/fetch-redirect", func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.Query().Get("url")
		u, err := url.Parse(raw)
		if err != nil || u.Host != r.Host {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		client := &http.Client{Timeout: 3 * time.Second}
		if !vuln {
			origin := r.Host
			client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
				if req.URL.Host != origin {
					return fmt.Errorf("cross-origin redirect roka")
				}
				return nil
			}
		}
		resp, err := client.Get(raw)
		if err != nil {
			fmt.Fprintf(w, "fetch-blocked")
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		fmt.Fprintf(w, "fetched-host=%s", u.Host)
	})
	// NEXT145 P17 proto-pollution MODEL named: Go me
	// prototype nahi, per-cb prototype map + object map JS
	// semantics model hai. Handler asal nested-map merge
	// logic chalata hai, probe pehchan kar jawab nahi.
	var protoMu sync.Mutex
	protoMap := map[string]map[string]string{}
	objectMap := map[string]map[string]string{}
	var merge func(dst map[string]string, src map[string]any, cb string)
	merge = func(dst map[string]string, src map[string]any, cb string) {
		for k, v := range src {
			if nested, ok := v.(map[string]any); ok {
				if k == "__proto__" {
					if vuln {
						if protoMap[cb] == nil {
							protoMap[cb] = map[string]string{}
						}
						for pk, pv := range nested {
							protoMap[cb][pk] = fmt.Sprint(pv)
						}
					}
					// clean: __proto__ strip
					continue
				}
				if k == "constructor" || k == "prototype" {
					continue
				}
				merge(dst, nested, cb)
				continue
			}
			dst[k] = fmt.Sprint(v)
		}
	}
	mux.HandleFunc("/api/profile/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		// api/profile/{merge|defaults}/{cb}
		if len(parts) != 4 {
			http.NotFound(w, r)
			return
		}
		action, cb := parts[2], parts[3]
		protoMu.Lock()
		defer protoMu.Unlock()
		if objectMap[cb] == nil {
			objectMap[cb] = map[string]string{}
		}
		switch action {
		case "merge":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			merge(objectMap[cb], body, cb)
			// Probe response me bheja gaya profile echo
			// ho sakta hai -- signal verify par hi hai.
			enc, _ := json.Marshal(body)
			fmt.Fprintf(w, "merged %s", enc)
		case "defaults":
			// Naya object: apni property + prototype se
			// inherit ki hui marker property.
			fmt.Fprintf(w, "displayName=%s shikariMarker=%s",
				objectMap[cb]["displayName"], protoMap[cb]["shikariMarker"])
		default:
			http.NotFound(w, r)
		}
	})
	// NEXT145 P18 XXE MODEL named: Go encoding/xml
	// external entity resolve nahi karta, vuln twin
	// vulnerable parser class (libxml/Java default) ka
	// chhota model hai. Loopback guard lazmi, warna test
	// khud SSRF banega.
	systemRe := regexp.MustCompile(`SYSTEM\s+"([^"]+)"`)
	mux.HandleFunc("/api/xml/import/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		m := systemRe.FindSubmatch(body)
		if m == nil {
			fmt.Fprint(w, "parsed-ok")
			return
		}
		if !vuln {
			fmt.Fprint(w, "parsed-no-external-resolve")
			return
		}
		u, err := url.Parse(string(m[1]))
		if err != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
			http.Error(w, "loopback guard: external entity sirf loopback sink par", http.StatusForbidden)
			return
		}
		resp, err := http.Get(string(m[1])) //nolint:bodyclose // model fetch, loopback guard upar
		if err != nil {
			fmt.Fprint(w, "entity-fetch-failed")
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		fmt.Fprint(w, "parsed-entity-resolved")
	})
	// NEXT145 P19 stored marker: asal store+render, view
	// dusra context alag handler; edit-view hamesha raw
	// (self-XSS ceiling extra negative ke liye).
	var profileMu sync.Mutex
	profiles := map[string]string{}
	mux.HandleFunc("/profile/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		// profile/{cb} | profile/{cb}/view | profile/{cb}/edit
		if len(parts) < 2 {
			http.NotFound(w, r)
			return
		}
		cb := parts[1]
		profileMu.Lock()
		defer profileMu.Unlock()
		if len(parts) == 2 {
			_ = r.ParseForm()
			profiles[cb] = r.Form.Get("display_name")
			fmt.Fprint(w, "stored")
			return
		}
		switch parts[2] {
		case "view":
			if vuln {
				fmt.Fprintf(w, "<div>%s</div>", profiles[cb])
			} else {
				fmt.Fprintf(w, "<div>%s</div>", html.EscapeString(profiles[cb]))
			}
		case "edit":
			fmt.Fprintf(w, "<input value=\"%s\">", profiles[cb])
		default:
			http.NotFound(w, r)
		}
	})
	// NEXT145 P20 race coupon: asal check-then-act logic,
	// deterministic barrier twin-only (live burst race
	// engine ka hai, farak named). Vuln batch arrivals
	// ikattha karke ek check par sab act karte hain;
	// sequential control batch size 1, dusra reject.
	// Clean mutex atomic ek entry.
	type couponState struct {
		used     bool
		entries  int
		arrivals int
		done     chan struct{}
	}
	var couponMu sync.Mutex
	coupons := map[string]*couponState{}
	mux.HandleFunc("/coupon/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 3 {
			http.NotFound(w, r)
			return
		}
		action, cb := parts[1], parts[2]
		switch action {
		case "ledger":
			couponMu.Lock()
			n := 0
			if st := coupons[cb]; st != nil {
				n = st.entries
			}
			couponMu.Unlock()
			if n >= 2 {
				fmt.Fprintf(w, "ledger-entries>=2 count=%d", n)
			} else {
				fmt.Fprintf(w, "ledger-entries=%d", n)
			}
		case "reset":
			couponMu.Lock()
			delete(coupons, cb)
			couponMu.Unlock()
			fmt.Fprint(w, "reset")
		case "redeem":
			var body struct {
				CouponCode string `json:"coupon_code"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.CouponCode != "OWN-MARKER-COUPON" {
				http.Error(w, "unknown coupon", http.StatusNotFound)
				return
			}
			if !vuln {
				couponMu.Lock()
				st := coupons[cb]
				if st == nil {
					st = &couponState{}
					coupons[cb] = st
				}
				if !st.used {
					st.used = true
					st.entries++
					couponMu.Unlock()
					fmt.Fprint(w, "redeemed")
				} else {
					couponMu.Unlock()
					http.Error(w, "already used", http.StatusConflict)
				}
				return
			}
			couponMu.Lock()
			st := coupons[cb]
			if st == nil || st.done == nil {
				st = &couponState{done: make(chan struct{})}
				if old := coupons[cb]; old != nil {
					st.used, st.entries = old.used, old.entries
				}
				coupons[cb] = st
				go func(st *couponState) {
					time.Sleep(120 * time.Millisecond)
					couponMu.Lock()
					// Check-then-act bug: ek check, poora
					// batch act -- double entry har run.
					if !st.used {
						st.entries += st.arrivals
						st.used = true
					}
					done := st.done
					st.done = nil
					st.arrivals = 0
					couponMu.Unlock()
					close(done)
				}(st)
			}
			st.arrivals++
			done := st.done
			couponMu.Unlock()
			<-done
			fmt.Fprint(w, "redeemed")
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

// TestNext136EveryPatternTwinSeededProof: library ka har
// pattern twin seeded proof ke bina ghuse hi nahi -- ye
// test wahi gate hai. 20 pattern (NEXT136 10 + NEXT144
// P11-P15 + NEXT145 P16-P20), har ek: vuln probe
// signal, vuln control saaf, clean probe saaf, clean
// control saaf. Ek bhi fail = library ka daava fail.
func TestNext136EveryPatternTwinSeededProof(t *testing.T) {
	lib, err := Load()
	if err != nil {
		t.Fatalf("library load: %v", err)
	}
	if len(lib) != 20 {
		t.Fatalf("patterns=%d want 20 (baseline 15 + NEXT145 P16-P20 seeded proof ke saath)", len(lib))
	}
	vulnSrv := httptest.NewServer(twinMux(true))
	defer vulnSrv.Close()
	cleanSrv := httptest.NewServer(twinMux(false))
	defer cleanSrv.Close()
	env, sink := oastSink(t)
	defer sink.Close()
	proven := 0
	for _, p := range lib {
		tp, err := ProveOnTwinsEnv(context.Background(), vulnSrv.URL, cleanSrv.URL, p, env)
		if err != nil {
			t.Fatalf("%s twin proof error: %v", p.ID, err)
		}
		if !tp.Proven {
			t.Errorf("%s NOT proven: vuln-probe signal=%v status=%d, %s",
				p.ID, tp.VulnProbe.Signal, tp.VulnProbe.Status, tp.NegativeNamed)
			continue
		}
		proven++
		t.Logf("%s proven: vuln-probe signal status=%d, %s", p.ID, tp.VulnProbe.Status, tp.NegativeNamed)
	}
	if proven != len(lib) {
		t.Fatalf("proven %d/%d -- bina proof wala pattern library me hai", proven, len(lib))
	}
}

// TestNext136LoaderFailLoud: bina proof/trap, unknown
// predicate, ajnabi chain link -- teeno par load fail.
func TestNext136LoaderFailLoud(t *testing.T) {
	lib, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(fn func(*Pattern)) []byte {
		cp := make([]Pattern, len(lib))
		copy(cp, lib)
		fn(&cp[0])
		data, _ := json.Marshal(libraryFile{Version: 1, Source: "test", Patterns: cp})
		return data
	}
	cases := map[string]func(*Pattern){
		"bina-seeded-proof": func(p *Pattern) { p.SeededProof = SeededProof{} },
		"trap-khaali":       func(p *Pattern) { p.FalsePositiveTrap = "" },
		"unknown-predicate": func(p *Pattern) { p.Preconditions = []string{"endpoint:ajnabi"} },
		"ajnabi-chain-link": func(p *Pattern) { p.ChainStep = "ajnabi-step" },
		"control-khaali":    func(p *Pattern) { p.BenignControl = "" },
		"severity-khaali":   func(p *Pattern) { p.SeverityCeiling = "" },
		"duplicate-id":      func(p *Pattern) { p.ID = lib[1].ID },
	}
	for name, fn := range cases {
		if _, err := Parse(mutate(fn)); err == nil {
			t.Errorf("%s: loader ne roka nahi -- fail-loud gate toota", name)
		} else {
			t.Logf("%s roka gaya: %v", name, err)
		}
	}
}

// TestNext136MatchPreconditionPoori: aadhi shart match
// nahi, poori shart match wajah ke saath; probe param
// surface par na ho to match nahi (spray nahi).
func TestNext136MatchPreconditionPoori(t *testing.T) {
	lib, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	// OAuth surface: oauth pattern mile, ssrf nahi.
	m := MatchPatterns(lib, Surface{Method: "GET", Path: "/oauth/authorize", Params: []string{"redirect_uri", "client_id"}})
	found := map[string]bool{}
	for _, mm := range m {
		found[mm.Pattern.ID] = true
		if !strings.Contains(mm.Wajah, "andaza hai daava nahi") {
			t.Errorf("%s wajah me andaza-seema nahi: %s", mm.Pattern.ID, mm.Wajah)
		}
	}
	if !found["pat.oauth-redirect-prefix"] {
		t.Errorf("oauth pattern match nahi hua, mile: %v", found)
	}
	if found["pat.ssrf-url-allowlist-prefix"] {
		t.Errorf("ssrf pattern bina url-param match ho gaya -- spray")
	}
	// Aadhi shart: oauth path par redirect_uri nahi.
	m = MatchPatterns(lib, Surface{Method: "GET", Path: "/oauth/authorize", Params: []string{"client_id"}})
	for _, mm := range m {
		if mm.Pattern.ID == "pat.oauth-redirect-prefix" {
			t.Errorf("aadhi precondition par oauth pattern match ho gaya")
		}
	}
	// Saaf surface: koi pattern nahi, negative counted.
	m = MatchPatterns(lib, Surface{Method: "GET", Path: "/about", Params: []string{"page"}})
	if len(m) != 0 {
		t.Errorf("saaf surface par %d pattern match -- jhootha match", len(m))
	}
}

// TestNext136TwinProbeLoopbackSeema: non-loopback par
// probe request 0, fail-loud.
func TestNext136TwinProbeLoopbackSeema(t *testing.T) {
	lib, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ProbeTwin(context.Background(), "https://example.com", lib[0]); err == nil {
		t.Fatal("non-loopback twin probe chal gaya -- seema tooti")
	} else {
		t.Logf("non-loopback roka gaya: %v", err)
	}
}

// oastSink loopback httptest sink hai jo per-cell token
// gin-ta hai (NEXT145 TwinEnv). TwinBase khaali hai --
// executor har twin ka apna base use karta hai.
func oastSink(t *testing.T) (TwinEnv, *httptest.Server) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[strings.TrimPrefix(r.URL.Path, "/")]++
		mu.Unlock()
		fmt.Fprint(w, "sink")
	}))
	env := TwinEnv{
		OASTURL: func(token string) string { return srv.URL + "/" + token },
		HitCount: func(token string) int {
			mu.Lock()
			defer mu.Unlock()
			return hits[token]
		},
	}
	return env, srv
}
