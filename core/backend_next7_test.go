package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lab twin: a Secure + host-only + expired cookie set loaded
// from the v1 store must obey browser sending rules on the
// core send path (the hunters' path), not just in
// core/sessions. Pre-fix LoadSessions dropped
// secure/hostOnly/expires, so all three leaked.
func TestNext7CoreSessionCookieFlagsEnforced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.json")
	doc := `{"version":1,"sessions":[{"role":"test-a","target":"example.test","cookies":[
		{"name":"secure_sess","value":"s1","domain":"example.test","path":"/","secure":true,"flagsKnown":true},
		{"name":"hostonly_sess","value":"h1","domain":"example.test","path":"/","hostOnly":true,"flagsKnown":true},
		{"name":"expired_sess","value":"e1","domain":"example.test","path":"/","expires":"2000-01-01T00:00:00Z","flagsKnown":true},
		{"name":"plain_sess","value":"p1","domain":"example.test","path":"/","flagsKnown":true}
	]}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := LoadSessions(path)
	if err != nil || len(list) != 1 {
		t.Fatalf("load err=%v n=%d", err, len(list))
	}
	s := list[0]

	httpHdr := s.HeaderForURL("http://example.test/account")
	if strings.Contains(httpHdr, "secure_sess") {
		t.Fatalf("Secure cookie sent over http: %q", httpHdr)
	}
	if strings.Contains(httpHdr, "expired_sess") {
		t.Fatalf("expired cookie sent: %q", httpHdr)
	}
	if !strings.Contains(httpHdr, "plain_sess=p1") || !strings.Contains(httpHdr, "hostonly_sess=h1") {
		t.Fatalf("live cookies missing on exact host: %q", httpHdr)
	}
	httpsHdr := s.HeaderForURL("https://example.test/account")
	if !strings.Contains(httpsHdr, "secure_sess=s1") {
		t.Fatalf("Secure cookie missing over https: %q", httpsHdr)
	}
	subHdr := s.HeaderForURL("https://api.example.test/account")
	if strings.Contains(subHdr, "hostonly_sess") {
		t.Fatalf("host-only cookie sent to subdomain: %q", subHdr)
	}
	if !strings.Contains(subHdr, "secure_sess=s1") {
		t.Fatalf("domain Secure cookie should ride to subdomain over https: %q", subHdr)
	}

	// Lab twin over real HTTP: capture what actually arrives.
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	// Twin session bound to 127.0.0.1 with a Secure cookie:
	// browsers treat loopback as trustworthy, twin must work.
	twinDoc := `{"version":1,"sessions":[{"role":"test-a","target":"127.0.0.1","cookies":[
		{"name":"twin_sess","value":"t1","domain":"127.0.0.1","path":"/","secure":true,"flagsKnown":true}
	]}]}`
	twinPath := filepath.Join(dir, "twin.json")
	if err := os.WriteFile(twinPath, []byte(twinDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	twin, err := LoadSessions(twinPath)
	if err != nil || len(twin) != 1 {
		t.Fatalf("twin load err=%v", err)
	}
	hdr := twin[0].HeaderForURL(srv.URL + "/account")
	req, _ := http.NewRequest("GET", srv.URL+"/account", nil)
	req.Header.Set("Cookie", hdr)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(gotCookie, "twin_sess=t1") {
		t.Fatalf("loopback twin Secure cookie not sent (hdr=%q arrived=%q)", hdr, gotCookie)
	}
}
