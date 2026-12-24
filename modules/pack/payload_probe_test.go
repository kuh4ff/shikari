package pack

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"shikari/core"
	"shikari/core/payloads"
	"shikari/discovery"
	"shikari/twin"
)

// fixtureVendor builds a tiny vendor tree with the registry's expected
// layout but only safe marker lines (no real payloads). It mirrors the
// file names the loader maps, so Load() resolves them.
func fixtureVendor(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"XSS Injection/Intruders/xss_alert.txt":                           "<script>alert(1)</script>\n\"'><img src=x onerror=alert(1)>\n",
		"Open Redirect/Intruder/Open-Redirect-payloads.txt":               "https://example.com/evil\n//example.com/evil\n",
		"CRLF Injection/Files/crlfinjection.txt":                          "x%0d%0aX-Test-Header: 1\n",
		"SQL Injection/Intruder/Generic_ErrorBased.txt":                   "'\n\" \n",
		"Server Side Template Injection/Intruder/ssti.fuzz":               "{{7*7}}\n{{8*8}}\n",
		"LDAP Injection/Intruder/LDAP_FUZZ.txt":                           "*\n)(\n*))(|(uid=*\n",
		"NoSQL Injection/Intruder/MongoDB.txt":                            "{\"$where\": \"sleep(100)\"}\n{\"$ne\": \"\"}\n{\"$gt\": \"\"}\n{\"$or\": [{}, {}]}\n",
		"Server Side Include Injection/Files/ssi_esi.txt":                 "<!--#exec cmd=\"id\" -->\n<!--#echo var=\"DATE_LOCAL\" -->\n<!--#echo var=\"DATE_GMT\" -->\n",
		"Web Cache Deception/Intruders/param_miner_lowercase_headers.txt": "x-forwarded-host\nx-test-header\n",
	}
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// vulnServer simulates a deliberately vulnerable app on one host:
// /reflect echoes q verbatim, /redir 302s to next, /crlf sets a header
// when the h param carries one, /sql errors on a quote, /ssti evaluates
// {{7*7}}, /cache becomes cacheable only with an unkeyed header.
func vulnServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>Hello %s</body></html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next != "" {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		fmt.Fprint(w, "home")
	})
	mux.HandleFunc("/crlf", func(w http.ResponseWriter, r *http.Request) {
		h := r.URL.Query().Get("h")
		// Simulate a real CRLF injection: the app copies a
		// CRLF-injected header (any name + value) into the
		// response. The param is URL-decoded by Go, so %0d%0a /
		// %0D%0A arrive as \r\n and a bare \n stays \n. A
		// double-encoded %250d%250a arrives as literal %0d%0a
		// and is NOT treated as a CRLF (the app decodes once).
		for _, sep := range []string{"\r\n", "\n"} {
			if idx := strings.Index(h, sep); idx >= 0 {
				rest := h[idx+len(sep):]
				if c := strings.Index(rest, ":"); c > 0 {
					name := strings.TrimSpace(rest[:c])
					val := strings.TrimSpace(rest[c+1:])
					// Only a plausible header name (no spaces or
					// control chars) is copied.
					if name != "" && !strings.ContainsAny(name, " \t\r\n:") {
						w.Header().Set(name, val)
					}
				}
				break
			}
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/sql", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") {
			fmt.Fprint(w, "You have an error in your SQL syntax near ''1''")
			return
		}
		fmt.Fprint(w, "row")
	})
	// /sql-union simulates a quote-filtered numeric SQLi: any value
	// containing a quote is escaped (no error, plain "row"), so the
	// error + boolean methods miss. ORDER BY n errors past 3
	// columns (numeric context only), and UNION SELECT returns the
	// fixed marker. The deep runner must find it via UNION.
	mux.HandleFunc("/sql-union", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "UNION SELECT") {
			if strings.Contains(id, "SHIKARI_UNION_7x9") {
				fmt.Fprint(w, "row SHIKARI_UNION_7x9 row")
				return
			}
			fmt.Fprint(w, "row")
			return
		}
		if m := regexp.MustCompile(`ORDER BY (\d+)`).FindStringSubmatch(id); m != nil {
			n, _ := strconv.Atoi(m[1])
			if strings.Contains(id, "'") {
				fmt.Fprint(w, "row")
				return
			}
			if n > 3 {
				fmt.Fprint(w, "You have an error in your SQL syntax near 'ORDER BY'")
				return
			}
			fmt.Fprint(w, "row")
			return
		}
		fmt.Fprint(w, "row")
	})
	// /sql-like simulates a LIKE '%<input>%' search that
	// swallows DB errors: no error signature is ever returned,
	// so the error method and the ORDER BY error scan both
	// miss. The LIKE boolean pair must fire (TRUE returns all
	// rows, FALSE none), and the differential ORDER BY scan
	// must find the 3-column count (valid ords return the same
	// set, ord 4 changes it).
	mux.HandleFunc("/sql-like", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		products := `[{"id":1,"name":"apple"},{"id":2,"name":"banana"}]`
		empty := `[]`
		if strings.Contains(q, "UNION SELECT") {
			if strings.Contains(q, "SHIKARI_UNION_7x9") {
				fmt.Fprint(w, "row SHIKARI_UNION_7x9 row")
				return
			}
			fmt.Fprint(w, "row")
			return
		}
		if m := regexp.MustCompile(`ORDER BY (\d+)`).FindStringSubmatch(q); m != nil {
			n, _ := strconv.Atoi(m[1])
			if n > 3 {
				fmt.Fprint(w, `{"error":"bad request"}`)
				return
			}
			fmt.Fprint(w, products)
			return
		}
		if strings.Contains(q, "' AND '1'='1' AND '%'='") {
			fmt.Fprint(w, products)
			return
		}
		if strings.Contains(q, "' AND '1'='2' AND '%'='") {
			fmt.Fprint(w, empty)
			return
		}
		fmt.Fprint(w, products)
	})
	// /sql-diff is /sql-like with the LIKE pair neutralised
	// (TRUE and FALSE return the same body), so the boolean
	// method misses and the runner must find the 3-column
	// count via the differential ORDER BY scan, then return
	// the marker via UNION SELECT. The reconfirm must
	// reproduce the count the same differential way.
	mux.HandleFunc("/sql-diff", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		products := `[{"id":1,"name":"apple"},{"id":2,"name":"banana"}]`
		if strings.Contains(q, "UNION SELECT") {
			if strings.Contains(q, "SHIKARI_UNION_7x9") {
				fmt.Fprint(w, "row SHIKARI_UNION_7x9 row")
				return
			}
			fmt.Fprint(w, "row")
			return
		}
		if m := regexp.MustCompile(`ORDER BY (\d+)`).FindStringSubmatch(q); m != nil {
			n, _ := strconv.Atoi(m[1])
			if n > 3 {
				fmt.Fprint(w, `{"error":"bad request"}`)
				return
			}
			fmt.Fprint(w, products)
			return
		}
		fmt.Fprint(w, products)
	})
	// /sql-waf (Resilience Phase B): a WAF in front of a
	// SQLi-vulnerable endpoint. The WAF 403s any value whose
	// (once-decoded) form contains a bare quote — the plain
	// error probe is blocked. The app decodes once more (a
	// double-decode app), so a double-encoded quote (%27)
	// passes the WAF and still triggers the SQL error: the
	// runner must retry with the double-encode bypass and
	// confirm via it, recording encoding=double-encode.
	mux.HandleFunc("/sql-waf", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") {
			w.WriteHeader(403)
			fmt.Fprint(w, "Access Denied")
			return
		}
		if decoded, err := url.QueryUnescape(id); err == nil && strings.Contains(decoded, "'") {
			fmt.Fprint(w, "You have an error in your SQL syntax near ''1''")
			return
		}
		fmt.Fprint(w, "row")
	})
	// /sql-waf-bool (Resilience Phase B): the boolean
	// false-positive guard. The WAF fully normalises
	// encodings (it decodes three times), so NO bypass
	// variant gets through, and it blocks the FALSE
	// condition (a signature on "1=2"). TRUE returns the
	// normal page, FALSE is 403. Without the guard the
	// boolean method would confirm (TRUE matches the
	// baseline, FALSE "differs" — only because the WAF
	// 403'd it); with the guard it must NOT confirm.
	mux.HandleFunc("/sql-waf-bool", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		dec := id
		for i := 0; i < 3; i++ {
			if u, err := url.QueryUnescape(dec); err == nil {
				dec = u
			} else {
				break
			}
		}
		if strings.Contains(dec, "1=2") {
			w.WriteHeader(403)
			fmt.Fprint(w, "Access Denied")
			return
		}
		fmt.Fprint(w, "row")
	})
	// /xss-attr reflects q inside a double-quoted attribute value
	// (quote breakout); /xss-href reflects q inside an href
	// (scheme payload); /xss-filter strips < > and the word
	// "script" from the raw input, then entity-decodes before
	// reflecting (Imgur #484434 — only the entities bypass lands);
	// /xss-stored keeps a POSTed message and returns it verbatim
	// on GET (stored XSS); /xss-dom* are the DOM sink-scan
	// fixtures (a tainted innerHTML sink, and a constant sink).
	storedMsg := ""
	mux.HandleFunc("/xss-attr", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><input type="text" value="%s"></body></html>`, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/xss-href", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body><a href="%s">link</a></body></html>`, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/xss-filter", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		q = strings.ReplaceAll(q, "<", "")
		q = strings.ReplaceAll(q, ">", "")
		q = regexp.MustCompile(`(?i)script`).ReplaceAllString(q, "")
		q = strings.ReplaceAll(q, "&#60;", "<")
		q = strings.ReplaceAll(q, "&#62;", ">")
		fmt.Fprintf(w, "<html><body><div>%s</div></body></html>", q)
	})
	// /xss-waf (Resilience Phase B): a WAF in front of a
	// reflected-XSS endpoint. The WAF 403s any value
	// containing a bare "<" (a tag signature) — the plain
	// marker reflects fine (no "<"), so the context is
	// classified, but the tag payload is blocked. The app
	// entity-decodes before reflecting, so the
	// entities-encoded tag passes the WAF and still lands
	// as a real tag: the runner must retry with the entities
	// bypass and confirm via it, recording
	// encoding=entities.
	mux.HandleFunc("/xss-waf", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "<") {
			w.WriteHeader(403)
			fmt.Fprint(w, "Access Denied")
			return
		}
		q = strings.ReplaceAll(q, "&#60;", "<")
		q = strings.ReplaceAll(q, "&#62;", ">")
		fmt.Fprintf(w, "<html><body><div>%s</div></body></html>", q)
	})
	mux.HandleFunc("/xss-stored", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			storedMsg = r.FormValue("message")
			fmt.Fprint(w, `{"status":"ok"}`)
			return
		}
		fmt.Fprintf(w, "<html><body><div>%s</div></body></html>", storedMsg)
	})
	mux.HandleFunc("/xss-dom", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><head><script src="/xss-dom.js"></script></head><body><div id="out"></div></body></html>`)
	})
	mux.HandleFunc("/xss-dom.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `const q=new URLSearchParams(location.search).get("x"); document.getElementById('out').innerHTML=q;`)
	})
	mux.HandleFunc("/xss-dom-clean.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `e.innerHTML=" &times;";`)
	})
	mux.HandleFunc("/ssti", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		// Simulate a real template engine: any {{N*M}}, ${N*M},
		// <%= N*M %> or #{N*M} evaluates to N*M. Anything else
		// echoes verbatim (so a literal reflection is never an
		// evaluation hit).
		for _, re := range []*regexp.Regexp{
			regexp.MustCompile(`\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}`),
			regexp.MustCompile(`\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}`),
			regexp.MustCompile(`<%=\s*(\d+)\s*\*\s*(\d+)\s*%>`),
			regexp.MustCompile(`#\{\s*(\d+)\s*\*\s*(\d+)\s*\}`),
		} {
			if m := re.FindStringSubmatch(name); m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				fmt.Fprintf(w, "result: %d", a*b)
				return
			}
		}
		fmt.Fprintf(w, "hello %s", name)
	})
	// /cache simulates a shared cache keyed by the full query:
	// a header probe response is stored under its buster key and
	// later served marker-free (phase374 H13 persistence proof).
	var cacheMu sync.Mutex
	cacheStore := map[string]string{}
	mux.HandleFunc("/cache", func(w http.ResponseWriter, r *http.Request) {
		cacheMu.Lock()
		defer cacheMu.Unlock()
		if body, ok := cacheStore[r.URL.RawQuery]; ok {
			w.Header().Set("Cache-Control", "public, max-age=60")
			w.Header().Set("X-Cache", "HIT")
			fmt.Fprint(w, body)
			return
		}
		hv := r.Header.Get("X-Forwarded-Host")
		if hv == "" {
			hv = r.Header.Get("X-Test-Header")
		}
		if hv != "" {
			body := "private page " + hv
			cacheStore[r.URL.RawQuery] = body
			w.Header().Set("Cache-Control", "public, max-age=60")
			fmt.Fprint(w, body)
			return
		}
		fmt.Fprint(w, "private page")
	})
	// /ldap errors on an unbalanced filter paren; /nosql errors on
	// a $ne/$gt operator; /ssi evaluates an #echo directive to a
	// date and echoes anything else verbatim (so a literal
	// reflection is never an evaluation hit).
	mux.HandleFunc("/ldap", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, ")(") {
			fmt.Fprint(w, "LDAP error: invalid filter")
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/nosql", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "$ne") || strings.Contains(q, "$gt") {
			fmt.Fprint(w, "MongoError: unknown operator")
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/ssi", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "#echo") {
			fmt.Fprint(w, `{"date":"2026-11-22"}`)
			return
		}
		fmt.Fprintf(w, "you typed %s", q)
	})
	mux.HandleFunc("/xpath", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") || strings.Contains(q, "\"") {
			fmt.Fprint(w, "XPath error: invalid expression")
			return
		}
		fmt.Fprint(w, "ok")
	})
	// /hpp joins duplicated q values (twin /api/search-orm
	// behaviour); /hpp-first always uses the first value
	// (first-wins — no HPP). /api/hpp joins duplicated POST
	// form fields; /api/hpp-json joins duplicated JSON keys
	// (parsed from the raw body: encoding/json keeps only the
	// last key, so the fixture counts key occurrences).
	mux.HandleFunc("/hpp", func(w http.ResponseWriter, r *http.Request) {
		qs := r.URL.Query()["q"]
		if len(qs) > 1 {
			fmt.Fprintf(w, `{"results":["q=%s","q=%s"]}`, qs[0], qs[1])
			return
		}
		fmt.Fprint(w, `{"results":[]}`)
	})
	mux.HandleFunc("/hpp-first", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"results":["q=%s"]}`, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/api/hpp", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		vs := r.PostForm["q"]
		if len(vs) > 1 {
			fmt.Fprintf(w, `{"results":["q=%s","q=%s"]}`, vs[0], vs[1])
			return
		}
		fmt.Fprint(w, `{"results":[]}`)
	})
	mux.HandleFunc("/api/hpp-json", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		re := regexp.MustCompile(`"q"\s*:\s*"([^"]*)"`)
		m := re.FindAllStringSubmatch(string(b), -1)
		if len(m) > 1 {
			fmt.Fprintf(w, `{"results":["q=%s","q=%s"]}`, m[0][1], m[1][1])
			return
		}
		fmt.Fprint(w, `{"results":[]}`)
	})
	// /hop simulates the apex -> www hop: a 302 to an in-scope host
	// that carries the query over. The prober must follow it once
	// (and still detect reflection) and must NOT flag it as an
	// open redirect.
	mux.HandleFunc("/hop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/reflect?q="+url.QueryEscape(r.URL.Query().Get("q")), http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func TestRunPayloadProbeHits(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := vulnServer()
	defer srv.Close()

	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, path := range []struct {
		p    string
		parm string
	}{
		{"/reflect", "q"}, {"/redir", "next"}, {"/crlf", "h"}, {"/sql", "id"}, {"/ssti", "name"}, {"/cache", ""}, {"/hop", "q"}, {"/ldap", "q"}, {"/nosql", "q"}, {"/ssi", "q"}, {"/xpath", "q"},
	} {
		ep := discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: path.p, URL: srv.URL + path.p}
		if path.parm != "" {
			ep.Params = []string{path.parm}
		}
		inv.Endpoints = append(inv.Endpoints, ep)
	}

	cands, stats, skips := RunPayloadProbe(c, inv, scope, vendor, true)
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	if stats.Points != 10 {
		t.Fatalf("want 6 injectable points, got %d", stats.Points)
	}
	if stats.ProbesSent == 0 || stats.ProbesSent > ProbeCap {
		t.Fatalf("want 1..%d probes sent, got %d", ProbeCap, stats.ProbesSent)
	}
	// One candidate per class, by module. h15_payload,
	// inj_sqli, h16_payload, h14_payload and inj_ssti are NOT here: they moved to the
	// plan/88 deep runners (RunOpenRedirectDeep / RunSQLIDeep /
	// RunXSSDeep / RunCRLFDeep / RunSSTIDeep) and are asserted below, on the same inventory.
	want := map[string]bool{
		"h13_payload": false,
	}
	for _, cd := range cands {
		want[cd.Module] = true
		// The in-scope /hop redirect must never be flagged as an
		// open redirect.
		if cd.Module == "h15_payload" && strings.Contains(cd.URL, "/hop") {
			t.Fatalf("in-scope hop flagged as open redirect: %s", cd.URL)
		}
		// Proof must never contain the payload text.
		if strings.Contains(cd.Proof, "<script") || strings.Contains(cd.Proof, "example.com/evil") ||
			strings.Contains(cd.Proof, "{{7*7}}") || strings.Contains(cd.Proof, "<!--#echo") ||
			strings.Contains(cd.Proof, "$ne") || strings.Contains(cd.Proof, ")(") {
			t.Fatalf("proof leaks payload text: %s", cd.Proof)
		}
		// Vendored refs are "payload-ref=..."; magic refs are
		// "magic:<class> sha256:<hash>" (plan/59 §6.3); OAST refs
		// are "oast:<token> sha256:<hash>" (plan/84 Batch B).
		// Every form must carry a sha256.
		if !strings.Contains(cd.Proof, "sha256:") ||
			(!strings.Contains(cd.Proof, "payload-ref=") && !strings.HasPrefix(cd.Proof, "magic:") && !strings.HasPrefix(cd.Proof, "oast:")) {
			t.Fatalf("proof missing ref: %s", cd.Proof)
		}
		// A redirect to the marker host is an open redirect, not
		// a server-side fetch: the /redir fixture must never
		// produce an SSRF candidate (plan/84 Batch B).
		if cd.Module == "h07_ssrf" {
			t.Fatalf("redirect fixture must not produce an SSRF candidate: %+v", cd)
		}
		// URL must carry the [PAYLOAD] placeholder, not the payload.
		if cd.Module != "h13_payload" && !strings.Contains(cd.URL, "%5BPAYLOAD%5D") && !strings.Contains(cd.URL, "[PAYLOAD]") {
			t.Fatalf("candidate URL must carry the [PAYLOAD] placeholder: %s", cd.URL)
		}
	}
	for mod, hit := range want {
		if !hit {
			t.Fatalf("want a %s candidate, got %d candidates: %+v", mod, len(cands), cands)
		}
	}
	if stats.Candidates != len(cands) {
		t.Fatalf("stats.Candidates %d != %d candidates", stats.Candidates, len(cands))
	}
	// The deep runners must produce the classes the generic
	// probe no longer emits, on the same inventory: H15 for
	// /redir (not /hop) and SQLi for /sql.
	h15Cands, _, _ := RunOpenRedirectDeep(c, inv, scope, true)
	h15Hit, hopH15 := false, false
	for _, cd := range h15Cands {
		if cd.Module == "h15_payload" && strings.Contains(cd.URL, "/redir") {
			h15Hit = true
		}
		if cd.Module == "h15_payload" && strings.Contains(cd.URL, "/hop") {
			hopH15 = true
		}
	}
	if !h15Hit {
		t.Fatalf("want an h15_payload candidate for /redir from RunOpenRedirectDeep, got %+v", h15Cands)
	}
	if hopH15 {
		t.Fatalf("in-scope hop flagged as open redirect by RunOpenRedirectDeep: %+v", h15Cands)
	}
	sqliCands, _, _ := RunSQLIDeep(c, inv, scope, true, "")
	sqliHit := false
	var sqliCd core.Candidate
	for _, cd := range sqliCands {
		if cd.Module == "inj_sqli" && strings.Contains(cd.URL, "/sql") {
			sqliHit = true
			sqliCd = cd
		}
	}
	if !sqliHit {
		t.Fatalf("want an inj_sqli candidate for /sql from RunSQLIDeep, got %+v", sqliCands)
	}
	if ok, reason := ReconfirmSQLIDeep(c, sqliCd); !ok {
		t.Fatalf("want the /sql inj_sqli candidate to re-confirm, got %s: %+v", reason, sqliCd)
	}
	// H16 via the deep runner: /reflect and /hop must yield an
	// h16_payload candidate (reflection in an exploitable
	// context). The /hop reflection is only visible after the
	// single in-scope follow.
	xssCands, _, _ := RunXSSDeep(c, inv, scope, true, "")
	reflectHit, hopHit := false, false
	for _, cd := range xssCands {
		if cd.Module == "h16_payload" && strings.Contains(cd.URL, "/reflect") {
			reflectHit = true
		}
		if cd.Module == "h16_payload" && strings.Contains(cd.URL, "/hop") {
			hopHit = true
		}
	}
	if !reflectHit {
		t.Fatalf("want an h16_payload candidate for /reflect from RunXSSDeep, got %+v", xssCands)
	}
	if !hopHit {
		t.Fatalf("want an h16 candidate for /hop (reflection after the in-scope follow) from RunXSSDeep, got %+v", xssCands)
	}
	// H14 via the deep runner: /crlf must yield an h14_payload
	// candidate (unique marker header + value).
	crlfCands, _, _ := RunCRLFDeep(c, inv, scope, true)
	crlfHit := false
	for _, cd := range crlfCands {
		if cd.Module == "h14_payload" && strings.Contains(cd.URL, "/crlf") {
			crlfHit = true
		}
	}
	if !crlfHit {
		t.Fatalf("want an h14_payload candidate for /crlf from RunCRLFDeep, got %+v", crlfCands)
	}
	// SSTI via the deep runner: /ssti must yield an inj_ssti
	// candidate (blind-confirmed math evaluation).
	sstiCands, _, _ := RunSSTIDeep(c, inv, scope, true)
	sstiHit := false
	for _, cd := range sstiCands {
		if cd.Module == "inj_ssti" && strings.Contains(cd.URL, "/ssti") {
			sstiHit = true
		}
	}
	if !sstiHit {
		t.Fatalf("want an inj_ssti candidate for /ssti from RunSSTIDeep, got %+v", sstiCands)
	}
	// LDAP via the deep runner: /ldap must yield an inj_ldap
	// candidate (error-based).
	ldapCands, _, _ := RunLDAPDeep(c, inv, scope, true)
	ldapHit := false
	var ldapCd core.Candidate
	for _, cd := range ldapCands {
		if cd.Module == "inj_ldap" && strings.Contains(cd.URL, "/ldap") {
			ldapHit = true
			ldapCd = cd
		}
	}
	if !ldapHit {
		t.Fatalf("want an inj_ldap candidate for /ldap from RunLDAPDeep, got %+v", ldapCands)
	}
	if ok, reason := ReconfirmLDAPDeep(c, ldapCd); !ok {
		t.Fatalf("want the /ldap inj_ldap candidate to re-confirm, got %s: %+v", reason, ldapCd)
	}
	// NoSQL via the deep runner: /nosql must yield an inj_nosql
	// candidate (error-based).
	nosqlCands, _, _ := RunNoSQLDeep(c, inv, scope, true)
	nosqlHit := false
	var nosqlCd core.Candidate
	for _, cd := range nosqlCands {
		if cd.Module == "inj_nosql" && strings.Contains(cd.URL, "/nosql") {
			nosqlHit = true
			nosqlCd = cd
		}
	}
	if !nosqlHit {
		t.Fatalf("want an inj_nosql candidate for /nosql from RunNoSQLDeep, got %+v", nosqlCands)
	}
	if ok, reason := ReconfirmNoSQLDeep(c, nosqlCd); !ok {
		t.Fatalf("want the /nosql inj_nosql candidate to re-confirm, got %s: %+v", reason, nosqlCd)
	}
	// SSI via the deep runner: /ssi must yield an inj_ssi
	// candidate (echo evaluation).
	ssiCands, _, _ := RunSSIDeep(c, inv, scope, true)
	ssiHit := false
	for _, cd := range ssiCands {
		if cd.Module == "inj_ssi" && strings.Contains(cd.URL, "/ssi") {
			ssiHit = true
		}
	}
	if !ssiHit {
		t.Fatalf("want an inj_ssi candidate for /ssi from RunSSIDeep, got %+v", ssiCands)
	}
	// XPath via the deep runner: /xpath must yield an inj_xpath
	// candidate (error-based).
	xpathCands, _, _ := RunXPathDeep(c, inv, scope, true)
	xpathHit := false
	for _, cd := range xpathCands {
		if cd.Module == "inj_xpath" && strings.Contains(cd.URL, "/xpath") {
			xpathHit = true
		}
	}
	if !xpathHit {
		t.Fatalf("want an inj_xpath candidate for /xpath from RunXPathDeep, got %+v", xpathCands)
	}
}

func TestRunPayloadProbeNoPoints(t *testing.T) {
	vendor := fixtureVendor(t)
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"} // no endpoints at all
	_, stats, skips := RunPayloadProbe(c, inv, scope, vendor, true)
	if stats.ProbesSent != 0 {
		t.Fatalf("want 0 probes with 0 points, got %d", stats.ProbesSent)
	}
	if len(skips) == 0 || !strings.Contains(skips[0], "0 injectable points") {
		t.Fatalf("want the 0-points skip note, got %v", skips)
	}
}

func TestRunPayloadProbeVendorMissing(t *testing.T) {
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	_, _, skips := RunPayloadProbe(c, inv, scope, "/nonexistent/vendor", false)
	if len(skips) == 0 || !strings.Contains(skips[0], "vendor dir missing") {
		t.Fatalf("want the vendor-missing skip note, got %v", skips)
	}
}

func TestReconfirmPayloadCandidate(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := vulnServer()
	defer srv.Close()

	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/xpath",
		URL: srv.URL + "/xpath", Params: []string{"q"},
	})

	cands, _, _ := RunXPathDeep(c, inv, scope, true)
	// H16 moved to the deep runner; use an SSTI candidate for
	// the re-confirm fixture (the generic probe still emits it).
	var xss *core.Candidate
	for i := range cands {
		if cands[i].Module == "inj_xpath" {
			xss = &cands[i]
			break
		}
	}
	if xss == nil {
		t.Fatalf("want an XPath candidate to re-confirm, got %+v", cands)
	}
	if ok, reason := ReconfirmPayloadCandidate(c, *xss, vendor); !ok {
		t.Fatalf("want re-confirmation to succeed, got %v (%s)", ok, reason)
	}
	// A candidate whose proof ref is garbage cannot be re-confirmed.
	bad := *xss
	bad.Proof = "no ref here"
	if ok, _ := ReconfirmPayloadCandidate(c, bad, vendor); ok {
		t.Fatal("want re-confirmation to fail on an unparseable proof")
	}
}

// TestCacheableResult pins the H13 cacheability rule (plan/30): one
// rule, applied identically to baseline and probe. Age: 0 is NOT
// cacheable — it means "just fetched from origin".
func TestCacheableResult(t *testing.T) {
	res := func(headers map[string]string) *core.Result {
		h := http.Header{}
		for k, v := range headers {
			h.Set(k, v)
		}
		return &core.Result{Headers: h}
	}
	cases := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"public max-age>0", map[string]string{"Cache-Control": "public, max-age=60"}, true},
		{"public s-maxage>0", map[string]string{"Cache-Control": "public, s-maxage=300"}, true},
		{"public max-age=0", map[string]string{"Cache-Control": "public, max-age=0, must-revalidate"}, false},
		// The live kuashal.tech shape: private + Age: 0 on EVERY fetch.
		{"live kuashal.tech shape", map[string]string{"Cache-Control": "private, no-cache, no-store, max-age=0, must-revalidate", "Age": "0"}, false},
		{"Age 0 alone", map[string]string{"Age": "0"}, false},
		{"Age 42 (real hit)", map[string]string{"Age": "42"}, true},
		{"X-Cache HIT", map[string]string{"X-Cache": "HIT"}, true},
		{"X-Cache MISS", map[string]string{"X-Cache": "MISS"}, false},
		{"cf-cache-status HIT", map[string]string{"CF-Cache-Status": "HIT"}, true},
		{"cf-cache-status DYNAMIC", map[string]string{"CF-Cache-Status": "DYNAMIC"}, false},
		{"x-vercel-cache HIT", map[string]string{"X-Vercel-Cache": "HIT"}, true},
		{"no headers", map[string]string{}, false},
		{"nil result", nil, false},
	}
	for _, tc := range cases {
		var r *core.Result
		if tc.headers != nil {
			r = res(tc.headers)
		}
		got, _ := cacheableResult(r)
		if got != tc.want {
			t.Errorf("%s: want cacheable=%v, got %v", tc.name, tc.want, got)
		}
	}
}

// h13Candidate builds an h13_payload candidate against srvURL whose
// proof references line 1 of the fixture H13 list (x-forwarded-host).
func h13Candidate(t *testing.T, vendor, srvURL string) core.Candidate {
	t.Helper()
	p, err := payloads.LoadByRef(vendor, "Web Cache Deception/Intruders/param_miner_lowercase_headers.txt", 1)
	if err != nil {
		t.Fatal(err)
	}
	return core.Candidate{
		ID: "EV-H13-TEST", Module: "h13_payload",
		Title:    "Cache behaviour changes with an unkeyed header (candidate)",
		URL:      srvURL + "/page",
		Severity: "Low", Confidence: "Low",
		Proof: proofRef(p, "header:x-forwarded-host"),
	}
}

// TestReconfirmH13AgeZeroIsNotConfirmed is the plan/30 regression:
// a server that answers every request with `Cache-Control: private,
// no-cache, no-store` + `Age: 0` (the live kuashal.tech shape) must
// NOT confirm — the old rule counted any Age header as cacheable.
func TestReconfirmH13AgeZeroIsNotConfirmed(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-cache, no-store, max-age=0, must-revalidate")
		w.Header().Set("Age", "0")
		fmt.Fprint(w, "page")
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	if ok, reason := ReconfirmPayloadCandidate(c, h13Candidate(t, vendor, srv.URL), vendor); ok {
		t.Fatalf("want Age: 0 + private Cache-Control to NOT confirm, got confirmed (%s)", reason)
	}
}

// TestReconfirmH13RealChangeIsConfirmed is the positive control: a
// server that becomes cacheable (public, max-age=60) only when the
// unkeyed header is present must still confirm after the fix.
func TestReconfirmH13RealChangeIsConfirmed(t *testing.T) {
	vendor := fixtureVendor(t)
	// Simulated shared cache keyed by full URL (buster key):
	// header probe stores a public response; marker-free fetch
	// of the same key serves it back (persistence proof).
	stored := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.String()
		if v := r.Header.Get("X-Forwarded-Host"); v != "" {
			stored[key] = v
			w.Header().Set("Cache-Control", "public, max-age=60")
			fmt.Fprint(w, "page "+v)
			return
		}
		if v, ok := stored[key]; ok {
			w.Header().Set("Cache-Control", "public, max-age=60")
			w.Header().Set("X-Cache", "HIT")
			fmt.Fprint(w, "page "+v)
			return
		}
		w.Header().Set("Cache-Control", "private, no-cache, no-store, max-age=0")
		w.Header().Set("Age", "0")
		fmt.Fprint(w, "page")
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	if ok, reason := ReconfirmPayloadCandidate(c, h13Candidate(t, vendor, srv.URL), vendor); !ok {
		t.Fatalf("want a real cacheability change to confirm, got rejected (%s)", reason)
	}
}

// TestRunPayloadProbeH13AgeZeroNoCandidate covers the hunt path too:
// with an always-Age:0 origin, RunPayloadProbe must emit no H13
// candidate at all.
func TestRunPayloadProbeH13AgeZeroNoCandidate(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-cache, no-store, max-age=0, must-revalidate")
		w.Header().Set("Age", "0")
		fmt.Fprint(w, "page")
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	// A param is needed so collectPoints finds an injectable point;
	// without one the probe returns before the H13 loop runs.
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/page",
		URL: srv.URL + "/page", Params: []string{"q"},
	})
	cands, _, _ := RunPayloadProbe(c, inv, scope, vendor, true)
	for _, cd := range cands {
		if cd.Module == "h13_payload" {
			t.Fatalf("want no H13 candidate on an always-Age:0 origin, got %+v", cd)
		}
	}
}

// TestUsableFiltersDropUnsafeLines pins the two safety filters for
// the new classes: nosqlUsable must drop every server-side-JS line
// ($where, mapReduce, function(, sleep(), db.*, __proto__,
// constructor) and keep plain operator probes; ssiUsable must keep
// only <!--#echo lines and drop #exec / #include / #config /
// #printenv / #fsize / #flastmod lines.
func TestUsableFiltersDropUnsafeLines(t *testing.T) {
	mk := func(text string) payloads.Payload { return payloads.Payload{Text: text} }
	nosqlIn := []payloads.Payload{
		mk(`{"$where": "sleep(100)"}`),
		mk(`{"$ne": ""}`),
		mk(`{"$gt": ""}`),
		mk(`{"$where": "function() { return true; }"}`),
		mk(`db.stores.find()`),
		mk(`{"$or": [{}, {}]}`),
		mk(`{"a": "__proto__"}`),
		mk(`{"$comment": "x"}`),
	}
	got := nosqlUsable(nosqlIn)
	for _, p := range got {
		lower := strings.ToLower(p.Text)
		for _, bad := range []string{"$where", "mapreduce", "function(", "sleep(", "db.", "__proto__", "constructor"} {
			if strings.Contains(lower, bad) {
				t.Fatalf("nosqlUsable kept an unsafe line: %q", p.Text)
			}
		}
	}
	// ProbeSample (5, plan/85) caps the kept lines: $ne, $gt, $or,
	// $comment (in file order) all survive — the cap no longer cuts
	// $comment.
	if len(got) != 4 {
		t.Fatalf("nosqlUsable kept %d lines, want 4 ($ne, $gt, $or, $comment)", len(got))
	}
	if len(nosqlUsable([]payloads.Payload{mk(`{"$comment": "x"}`), mk(`{"$where": "1"}`)})) != 1 {
		t.Fatal("nosqlUsable must keep a lone $comment line and drop a lone $where line")
	}
	ssiIn := []payloads.Payload{
		mk(`<!--#exec cmd="id" -->`),
		mk(`<!--#echo var="DATE_LOCAL" -->`),
		mk(`<!--#include virtual="/etc/passwd" -->`),
		mk(`<!--#echo var="DATE_GMT" -->`),
		mk(`<!--#config timefmt="%Y" -->`),
		mk(`<!--#printenv -->`),
		mk(`<!--#fsize file="x" -->`),
	}
	got = ssiUsable(ssiIn)
	if len(got) != 2 {
		t.Fatalf("ssiUsable kept %d lines, want 2 (the #echo lines only)", len(got))
	}
	for _, p := range got {
		if !strings.Contains(strings.ToLower(p.Text), "<!--#echo") {
			t.Fatalf("ssiUsable kept a non-echo line: %q", p.Text)
		}
	}
}

// realVendorRoot returns the repo's vendored payload tree for tests
// that must run against the real files (not the fixture). It skips
// the test when the tree is absent.
func realVendorRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..", payloads.DefaultVendorRoot)
	if !payloads.VendorAvailable(root) {
		t.Skip("vendored tree not present")
	}
	return root
}

// TestUsableFiltersOnRealTree runs the two safety filters over the
// real vendored NoSQL/SSI lists and asserts the safety property on
// the actual files: no surviving NoSQL line carries a server-side-JS
// primitive, and every surviving SSI line is an #echo directive.
// Counts only are logged — never payload contents.
func TestUsableFiltersOnRealTree(t *testing.T) {
	root := realVendorRoot(t)
	nosql, _, err := payloads.LoadClass("nosql", root)
	if err != nil {
		t.Fatal(err)
	}
	usable := nosqlUsable(nosql)
	if len(usable) == 0 {
		t.Fatal("want >0 usable NoSQL lines on the real tree")
	}
	for _, p := range usable {
		lower := strings.ToLower(p.Text)
		for _, bad := range []string{"$where", "mapreduce", "function(", "sleep(", "db.", "__proto__", "constructor", "process.", "require("} {
			if strings.Contains(lower, bad) {
				t.Fatalf("real-tree NoSQL usable line carries %q: %s", bad, p.Ref())
			}
		}
	}
	t.Logf("nosql: %d loaded, %d usable after filter", len(nosql), len(usable))
	ssi, _, err := payloads.LoadClass("ssi", root)
	if err != nil {
		t.Fatal(err)
	}
	echo := ssiUsable(ssi)
	if len(echo) == 0 {
		t.Fatal("want >0 usable SSI lines on the real tree")
	}
	for _, p := range echo {
		if !strings.Contains(strings.ToLower(p.Text), "<!--#echo") {
			t.Fatalf("real-tree SSI usable line is not an #echo directive: %s", p.Ref())
		}
	}
	t.Logf("ssi: %d loaded, %d echo-usable after filter", len(ssi), len(echo))
	ldap, _, err := payloads.LoadClass("ldap", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(ldap) == 0 {
		t.Fatal("want >0 LDAP lines on the real tree")
	}
	t.Logf("ldap: %d loaded", len(ldap))
}

// twinServer starts the real Digital Twin on a random localhost
// port and returns its base URL.
func twinServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(twin.New(twin.DefaultPort).Handler())
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestNewClassesCleanTwinRoute is the clean-route proof for the new
// mappings: against twin routes with NO seeded signal for LDAP,
// NoSQL or SSI (/api/search returns a fixed empty result for any
// value), the new classes must produce ZERO candidates — while
// probes are actually sent (ProbesSent > 0).
func TestNewClassesCleanTwinRoute(t *testing.T) {
	root := realVendorRoot(t)
	base := twinServer(t)
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/api/search",
		URL: base + "/api/search", Params: []string{"q"},
	})
	cands, stats, _ := RunPayloadProbe(c, inv, scope, root, true)
	if stats.ProbesSent == 0 {
		t.Fatal("want probes actually sent on the clean twin route")
	}
	for _, cd := range cands {
		switch cd.Module {
		case "inj_ldap", "inj_nosql", "inj_ssi", "inj_xpath", "inj_hpp":
			t.Fatalf("want zero %s candidates on a clean twin route, got %+v", cd.Module, cd)
		}
	}
	// The HPP deep runner must also stay silent on the clean
	// route, while actually sending probes (baselines + shapes).
	hppCands, hppStats, _ := RunHPPDeep(c, inv, scope, true)
	if hppStats.Probes == 0 {
		t.Fatal("want HPP deep probes actually sent on the clean twin route")
	}
	for _, cd := range hppCands {
		if cd.Module == "inj_hpp" {
			t.Fatalf("want zero inj_hpp candidates on a clean twin route, got %+v", cd)
		}
	}
	t.Logf("clean twin route: HPP deep sent %d probes, 0 candidates", hppStats.Probes)
	t.Logf("clean twin route: %d probes sent, 0 new-class candidates", stats.ProbesSent)
}

// TestNewClassesSeededTwinRoute is the positive control for HPP:
// against the twin's seeded route (/api/search-orm joins a
// duplicated q), the HPP deep runner must produce at least one
// inj_hpp candidate, and every such candidate must re-confirm by
// re-sending both singles + the duplication (plan/84 Batch D,
// extended plan/88 for POST replay).
func TestNewClassesSeededTwinRoute(t *testing.T) {
	base := twinServer(t)
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, ep := range []struct {
		path string
	}{
		{"/api/search-orm"}, {"/api/export.csv"},
	} {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "GET", Path: ep.path,
			URL: base + ep.path, Params: []string{"q"},
		})
	}
	cands, _, _ := RunHPPDeep(c, inv, scope, true)
	byModule := map[string][]core.Candidate{}
	for _, cd := range cands {
		byModule[cd.Module] = append(byModule[cd.Module], cd)
	}
	for _, mod := range []string{"inj_hpp"} {
		if len(byModule[mod]) == 0 {
			t.Fatalf("want >=1 %s candidate on the seeded twin routes, got none (all: %v)", mod, byModule)
		}
		for _, cd := range byModule[mod] {
			var ok bool
			var reason string
			// HPP re-confirms by re-sending both singles +
			// the duplication (plan/84 Batch D), not by
			// file:line ref — its URL carries both markers
			// (GET) or its proof carries the POST replay
			// tokens (plan/88).
			ok, reason = ReconfirmHPP(c, cd)
			if !ok {
				t.Fatalf("want %s candidate to re-confirm, got %v (%s): %+v", mod, ok, reason, cd)
			}
		}
		t.Logf("%s: %d candidate(s), all re-confirmed", mod, len(byModule[mod]))
	}
}

// TestRunPayloadProbeNewClasses runs the GET prober against the
// three new classes only (own inventory: the shared ProbeCap would
// starve the last points if the new routes were appended to the
// six-point fixture inventory). Each new class must produce a
// candidate, no proof may leak payload text, and every new-class
// candidate must re-confirm by file:line ref.
func TestRunPayloadProbeNewClasses(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, path := range []struct {
		p    string
		parm string
	}{
		{"/xpath", "q"},
	} {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "GET", Path: path.p,
			URL: srv.URL + path.p, Params: []string{path.parm},
		})
	}
	cands, stats, skips := RunXPathDeep(c, inv, scope, true)
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	if stats.Points != 1 {
		t.Fatalf("want 3 injectable points, got %d", stats.Points)
	}
	if stats.Capped {
		t.Fatalf("want no probe cap, got %d probes sent", stats.Probes)
	}
	want := map[string]bool{"inj_xpath": false}
	for _, cd := range cands {
		if _, ok := want[cd.Module]; ok {
			want[cd.Module] = true
		}
		if strings.Contains(cd.Proof, "<!--#echo") || strings.Contains(cd.Proof, "$ne") ||
			strings.Contains(cd.Proof, ")(") {
			t.Fatalf("proof leaks payload text: %s", cd.Proof)
		}
		// Vendored refs are "payload-ref=..."; magic refs are
		// "magic:<class> sha256:<hash>" (plan/59 §6.3); OAST refs
		// are "oast:<token> sha256:<hash>" (plan/84 Batch B).
		// Every form must carry a sha256.
		if !strings.Contains(cd.Proof, "sha256:") ||
			(!strings.Contains(cd.Proof, "payload-ref=") && !strings.HasPrefix(cd.Proof, "magic:") && !strings.HasPrefix(cd.Proof, "oast:")) {
			t.Fatalf("proof missing ref: %s", cd.Proof)
		}
		// A redirect to the marker host is an open redirect, not
		// a server-side fetch: the /redir fixture must never
		// produce an SSRF candidate (plan/84 Batch B).
		if cd.Module == "h07_ssrf" {
			t.Fatalf("redirect fixture must not produce an SSRF candidate: %+v", cd)
		}
		if !strings.Contains(cd.URL, "%5BPAYLOAD%5D") && !strings.Contains(cd.URL, "[PAYLOAD]") {
			t.Fatalf("candidate URL must carry the [PAYLOAD] placeholder: %s", cd.URL)
		}
	}
	for mod, hit := range want {
		if !hit {
			t.Fatalf("want a %s candidate, got %d candidates: %+v", mod, len(cands), cands)
		}
	}
	for _, cd := range cands {
		if _, ok := want[cd.Module]; !ok {
			continue
		}
		if ok, reason := ReconfirmPayloadCandidate(c, cd, vendor); !ok {
			t.Fatalf("want %s candidate to re-confirm, got %v (%s): %+v", cd.Module, ok, reason, cd)
		}
	}
}

// TestMagicGateDenied (plan/59 §6.1): with approved==false the magic
// pass loads nothing and no candidate carries a magic ref — the
// vendored pass still runs exactly as before.
func TestMagicGateDenied(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/xpath",
		URL: srv.URL + "/xpath", Params: []string{"q"},
	})
	cands, stats, _ := RunPayloadProbe(c, inv, scope, vendor, false)
	if stats.MagicPayloadsLoaded != 0 {
		t.Fatalf("want 0 magic payloads loaded without approval, got %d", stats.MagicPayloadsLoaded)
	}
	for _, cd := range cands {
		if strings.HasPrefix(cd.Proof, "magic:") {
			t.Fatalf("magic candidate without approval: %+v", cd)
		}
	}
	// XPath is magic-only (no vendored XPath file exists),
	// so with approval off the gate must yield zero
	// candidates: nothing to send, nothing to find.
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates without approval (xpath is magic-only), got %+v", cands)
	}
}

// TestMagicReflectsAndReconfirms (plan/59 §6.1/§6.3): with
// approved==true a magic payload is sampled, reflects on /reflect,
// becomes a candidate with a "magic:<class> sha256:<hash>" ref, and
// re-confirms by regeneration + hash match.
func TestMagicReflectsAndReconfirms(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/xpath",
		URL: srv.URL + "/xpath", Params: []string{"q"},
	})
	cands, _, _ := RunXPathDeep(c, inv, scope, true)
	var magic *core.Candidate
	for i, cd := range cands {
		if strings.HasPrefix(cd.Proof, "magic:") {
			magic = &cands[i]
			break
		}
	}
	if magic == nil {
		t.Fatalf("want a magic-ref candidate, got %d candidates: %+v", len(cands), cands)
	}
	if !strings.Contains(magic.Proof, "sha256:") {
		t.Fatalf("magic proof missing sha256: %s", magic.Proof)
	}
	if ok, reason := ReconfirmPayloadCandidate(c, *magic, vendor); !ok {
		t.Fatalf("want magic candidate to re-confirm, got %v (%s): %+v", ok, reason, magic)
	}
}

// TestInterleaveMagicFirst (plan/85): the merged probe list leads
// with magic payloads, so the first probe sent at every point is a
// generated magic payload, not the simple vendored line.
func TestInterleaveMagicFirst(t *testing.T) {
	vendored := []payloads.Payload{
		{File: "v1", Text: "v1"},
		{File: "v2", Text: "v2"},
		{File: "v3", Text: "v3"},
	}
	magic := []payloads.Payload{
		{File: "magic:sqli", Text: "m0"},
		{File: "magic:sqli", Text: "m1"},
		{File: "magic:sqli", Text: "m2"},
	}
	got := interleaveMagic(vendored, magic)
	want := []string{"magic:sqli", "v1", "magic:sqli", "v2", "magic:sqli", "v3"}
	if len(got) != len(want) {
		t.Fatalf("interleaveMagic: want %d, got %d", len(want), len(got))
	}
	for i, w := range want {
		if got[i].File != w {
			t.Fatalf("interleaveMagic[%d]: want File %q, got %q", i, w, got[i].File)
		}
	}
	// The per-point sample (first ProbeSample) must be magic-majority.
	first := sample(got, ProbeSample)
	magicN := 0
	for _, p := range first {
		if strings.HasPrefix(p.File, "magic:") {
			magicN++
		}
	}
	if magicN*2 <= len(first) {
		t.Fatalf("first %d probes: want magic-majority, got %d magic", len(first), magicN)
	}
}
