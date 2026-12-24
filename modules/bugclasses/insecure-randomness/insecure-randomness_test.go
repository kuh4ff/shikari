package insecrandom

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestTokenWeak(t *testing.T) {
	cases := []struct {
		tok  string
		weak bool
	}{
		{"abc123", true},           // short
		{"1234567890123456", true}, // numeric-only
		{"abcdefghijklmnop", true}, // sequential run
		{"aaaaaaaaaaaaaaaa", true}, // repeated char
		{"abababababababab", true}, // tiny alphabet
		{"9f2c41a7e8b3d506c7a1e9f0b4d2c8a6", false},
		{"X7kQ2mZ9pL4wR8vT1yU5nB3cD6", false},
	}
	for _, tc := range cases {
		weak, why := tokenWeak(tc.tok)
		if weak != tc.weak {
			t.Errorf("tokenWeak(%q) = %v (%s), want %v", tc.tok, weak, why, tc.weak)
		}
	}
}

func TestMaskTokenShort(t *testing.T) {
	// Regression (2026-11-27, hostinger.com run): maskToken("1")
	// panicked with "slice bounds out of range [:2] with length 1".
	// A 1-char cookie value is a real input - collectTokens admits
	// any non-empty cookie value.
	// phase374 P1: first4+last4 leaked 8/9 chars. Mask must
	// never contain the token body past char 2.
	for _, in := range []string{"1", "ab", "abcdefgh", "abcdefghi", "123456789"} {
		got := maskToken(in)
		if len(in) > 2 && strings.Contains(got, in[2:]) {
			t.Errorf("maskToken(%q) leaks token body: %q", in, got)
		}
		if !strings.Contains(got, "len=") {
			t.Errorf("maskToken(%q) must carry length: %q", in, got)
		}
	}
}

func TestRunShortCookie(t *testing.T) {
	// A 1-char session cookie must be flagged as a weak token, not
	// crash the hunter (same regression as TestMaskTokenShort, but
	// through the full Run path with a live response).
	mux := http.NewServeMux()
	mux.HandleFunc("/short", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "1", Path: "/"})
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/short", URL: srv.URL + "/short"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) == 0 {
		t.Fatal("want a candidate for the 1-char session cookie (short token)")
	}
	for _, cd := range cands {
		// The fixture serves the same 1-char cookie on both fetches,
		// so the repeated-token branch fires first (Run emits
		// repeated before weak). Either check proves the 1-char
		// value was handled, not crashed on.
		if !strings.Contains(cd.Proof, "repeated-token") && !strings.Contains(cd.Proof, "short token") {
			t.Fatalf("want a repeated-token or short-token reason in the proof, got %q", cd.Proof)
		}
		if !strings.Contains(cd.Proof, "1...") {
			t.Fatalf("want the masked 1-char sample in the proof, got %q", cd.Proof)
		}
	}
}

func TestCollectTokensBaseline(t *testing.T) {
	// Baseline containing a token-like string in prose must not be
	// collected as a token: only cookies / csrf fields / URL params.
	res := &core.Result{
		URL:  "http://127.0.0.1/page",
		Body: `<html>Your session token is shown in the docs as an example.</html>`,
	}
	if got := collectTokens(res); len(got) != 0 {
		t.Fatalf("want 0 tokens from prose, got %v", got)
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRun(t *testing.T) {
	var n int32
	mux := http.NewServeMux()
	// Weak + repeated: same short session cookie every time.
	mux.HandleFunc("/weak", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
		_, _ = w.Write([]byte("ok"))
	})
	// Clean: fresh 32-char session each request.
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		v := "K7mQ2xZ9pL4wR8vT1yU5nB3cD6eF" + string(rune('A'+atomic.AddInt32(&n, 1)%26))
		http.SetCookie(w, &http.Cookie{Name: "session", Value: v, Path: "/"})
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/weak", URL: srv.URL + "/weak"},
		{Method: "GET", Path: "/clean", URL: srv.URL + "/clean"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) == 0 {
		t.Fatal("want candidates for the weak/repeated token route")
	}
	for _, cd := range cands {
		if !strings.Contains(cd.URL, "/weak") {
			t.Fatalf("clean route must not be flagged, got %+v", cd)
		}
		if strings.Contains(cd.Proof, "abc123") {
			t.Fatalf("proof must never contain a full token: %q", cd.Proof)
		}
		ok, _ := (Hunter{}).Reconfirm(c, cd)
		if !ok {
			t.Fatalf("want reconfirm to reproduce %+v", cd)
		}
	}
}

// TestRunStaticCookieValuesNotRepeated is the gap-3 regression
// test (fix-all 2026-12-03): r6/r7 flagged static cookie values
// ("/", "functional", "IN", "0") and static JS fragments as
// BC25 Medium. A value that repeats but is not a token-like
// cookie must yield zero candidates.
func TestRunStaticCookieValuesNotRepeated(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/static", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "consent", Value: "functional", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "country", Value: "IN", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "flag", Value: "0", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "x", Value: "/", Path: "/"})
		_, _ = w.Write([]byte(`<html><input name="csrf_token" value="7e4b1234abcd4353"></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/static", URL: srv.URL + "/static"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates for static cookie values, got %d: %+v", len(cands), cands)
	}
}

// TestRunLongCookieRepeatedStillFlags guards the other side: a
// long mixed cookie that really repeats across fetches must
// still be flagged, with the source and triage note in the proof.
func TestRunLongCookieRepeatedStillFlags(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/sess", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "9f2c41a7E8b3D506c7A1e9F0b4D2c8A6", Path: "/"})
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/sess", URL: srv.URL + "/sess"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want exactly 1 repeated-token candidate, got %d: %+v", len(cands), cands)
	}
	if !strings.Contains(cands[0].Proof, "repeated-token") ||
		!strings.Contains(cands[0].Proof, "source=cookie") ||
		!strings.Contains(cands[0].Proof, "not a static preference value") {
		t.Fatalf("repeated-token proof must carry source + triage note, got %q", cands[0].Proof)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cands[0]); !ok {
		t.Fatalf("want reconfirm to reproduce %+v", cands[0])
	}
}
