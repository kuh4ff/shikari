package keys

// Validator tests against fake HTTP servers (httptest). On the
// laptop these run against host-IP servers instead — WSL2 NAT
// cannot reach Windows loopback — but the validator only ever
// sees a base URL, so httptest is the same code path. No real
// credential appears here: every "key" is synthetic.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func testClientFor(t *testing.T, id string, srv *httptest.Server) *Client {
	t.Helper()
	return &Client{HTTP: srv.Client(), Bases: map[string]string{id: srv.URL}}
}

func TestValidateShodanFakeServer(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("key") != "0123456789abcdef0123456789abcdef" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"plan":"free","query_credits":100,"scan_credits":100}`)
	}))
	defer srv.Close()
	c := testClientFor(t, "shodan", srv)
	r := c.Validate(context.Background(), "shodan", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusOK || !strings.Contains(r.Detail, "free") {
		t.Errorf("shodan ok: %+v", r)
	}
	r = c.Validate(context.Background(), "shodan", Entry{Value: "fedcba9876543210fedcba9876543210"})
	if r.Status != StatusInvalid {
		t.Errorf("shodan bad key must be invalid: %+v", r)
	}
}

func TestValidateRetryOn500ThenOK(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, `{"plan":"free","query_credits":1,"scan_credits":1}`)
	}))
	defer srv.Close()
	c := testClientFor(t, "shodan", srv)
	r := c.Validate(context.Background(), "shodan", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusOK {
		t.Errorf("500 then 200 must succeed after 1 retry: %+v", r)
	}
	if calls.Load() != 2 {
		t.Errorf("want exactly 2 attempts (1 retry), got %d", calls.Load())
	}
}

func TestValidateNoRetryOn401(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	c := testClientFor(t, "shodan", srv)
	r := c.Validate(context.Background(), "shodan", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusInvalid {
		t.Errorf("401 must be invalid: %+v", r)
	}
	if calls.Load() != 1 {
		t.Errorf("401 must not be retried, got %d calls", calls.Load())
	}
}

func TestValidateNetworkErrorIsUnknownNeverInvalid(t *testing.T) {
	// Point at a closed server: transport error, not a verdict.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	c := &Client{HTTP: http.DefaultClient, Bases: map[string]string{"shodan": url}}
	r := c.Validate(context.Background(), "shodan", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusUnknown || !r.NetworkError {
		t.Errorf("transport error must be unknown+NetworkError, never invalid: %+v", r)
	}
}

func TestValidateCensysLegacyAndPAT(t *testing.T) {
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "01234567-89ab-cdef-0123-456789abcdef" || p != "0123456789abcdef0123" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"result":{"ip":"8.8.8.8"}}`)
	}))
	defer legacy.Close()
	c := testClientFor(t, "censys_legacy", legacy)
	r := c.Validate(context.Background(), "censys_legacy", Entry{ID: "01234567-89ab-cdef-0123-456789abcdef", Secret: "0123456789abcdef0123"})
	if r.Status != StatusOK {
		t.Errorf("censys legacy ok: %+v", r)
	}
	r = c.Validate(context.Background(), "censys_legacy", Entry{ID: "01234567-89ab-cdef-0123-456789abcdef", Secret: "wrongsecret0123456789"})
	if r.Status != StatusInvalid {
		t.Errorf("censys legacy bad secret must be invalid: %+v", r)
	}

	pat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pat0123456789abcdef" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"ip":"8.8.8.8"}`)
	}))
	defer pat.Close()
	c2 := testClientFor(t, "censys_pat", pat)
	r = c2.Validate(context.Background(), "censys_pat", Entry{Value: "pat0123456789abcdef"})
	if r.Status != StatusOK {
		t.Errorf("censys PAT ok: %+v", r)
	}
}

func TestValidateWPScanQuota(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token token=tok1234567890abcdef" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"requests_remaining": 25}`)
	}))
	defer srv.Close()
	c := testClientFor(t, "wpscan", srv)
	r := c.Validate(context.Background(), "wpscan", Entry{Value: "tok1234567890abcdef"})
	if r.Status != StatusOK || !strings.Contains(r.Detail, "25") {
		t.Errorf("wpscan ok must report remaining quota: %+v", r)
	}
}

func TestValidateGitHubExpiryHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghp_abcdefghij1234567890" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("X-OAuth-Scopes", "public_repo, read:user")
		if r.URL.Path == "/user" {
			w.Header().Set("GitHub-Authentication-Token-Expiration", "2027-11-27T00:00:00Z")
			fmt.Fprint(w, `{"login":"tester"}`)
			return
		}
		fmt.Fprint(w, `{"rate":{"limit":5000,"remaining":4999}}`)
	}))
	defer srv.Close()
	c := testClientFor(t, "github", srv)
	r := c.Validate(context.Background(), "github", Entry{Value: "ghp_abcdefghij1234567890"})
	if r.Status != StatusOK {
		t.Errorf("github ok: %+v", r)
	}
	if r.Expires == nil || r.Expires.Format("2006-01-02") != "2027-11-27" {
		t.Errorf("github expiry header must be parsed, got %+v", r.Expires)
	}
	if len(r.Scopes) == 0 || r.Scopes[0] != "public_repo" {
		t.Errorf("github scopes must be observed, got %v", r.Scopes)
	}
	if strings.Contains(r.Detail, "ghp_abcdefghij1234567890") {
		t.Errorf("github Detail leaked the token: %q", r.Detail)
	}
}

func TestValidateGitHubUser403StillOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/user" {
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, `{"rate":{"limit":5000,"remaining":4999}}`)
	}))
	defer srv.Close()
	c := testClientFor(t, "github", srv)
	r := c.Validate(context.Background(), "github", Entry{Value: "ghp_abcdefghij1234567890"})
	if r.Status != StatusOK {
		t.Errorf("github /user 403 (lacks read:user) must still be ok: %+v", r)
	}
}

func TestValidateGitLabRevokedIsExpired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "glpat-abcdefghij123456" {
			w.WriteHeader(401)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/personal_access_tokens/self") {
			fmt.Fprint(w, `{"expires_at":"2027-01-01","revoked":true,"active":false}`)
			return
		}
		fmt.Fprint(w, `{"id":1,"username":"tester"}`)
	}))
	defer srv.Close()
	c := testClientFor(t, "gitlab", srv)
	r := c.Validate(context.Background(), "gitlab", Entry{Value: "glpat-abcdefghij123456"})
	if r.Status != StatusExpired {
		t.Errorf("revoked GitLab token must be expired: %+v", r)
	}
}

func TestValidateFOFA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("email") != "researcher@shikari-test.dev" || r.URL.Query().Get("key") != "0123456789abcdef" {
			fmt.Fprint(w, `{"error":true,"errmsg":"Invalid key"}`)
			return
		}
		fmt.Fprint(w, `{"error":false,"email":"researcher@shikari-test.dev","isvip":false}`)
	}))
	defer srv.Close()
	c := testClientFor(t, "fofa", srv)
	r := c.Validate(context.Background(), "fofa", Entry{ID: "researcher@shikari-test.dev", Secret: "0123456789abcdef"})
	if r.Status != StatusOK {
		t.Errorf("fofa ok: %+v", r)
	}
	r = c.Validate(context.Background(), "fofa", Entry{ID: "researcher@shikari-test.dev", Secret: "wrongkey0123456789"})
	if r.Status != StatusInvalid {
		t.Errorf("fofa error:true must be invalid: %+v", r)
	}
}

func TestValidateZoomEyeCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("API-KEY") != "01234567-89ab-cdef-0123-456789abcdef" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"code":60000,"data":{"plan":"developer"}}`)
	}))
	defer srv.Close()
	c := testClientFor(t, "zoomeye", srv)
	r := c.Validate(context.Background(), "zoomeye", Entry{Value: "01234567-89ab-cdef-0123-456789abcdef"})
	if r.Status != StatusOK {
		t.Errorf("zoomeye code 60000 must be ok: %+v", r)
	}
	// An unverified numeric code is unknown, never invalid.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"code":60001,"message":"something unrecognized"}`)
	}))
	defer srv2.Close()
	c2 := testClientFor(t, "zoomeye", srv2)
	r = c2.Validate(context.Background(), "zoomeye", Entry{Value: "01234567-89ab-cdef-0123-456789abcdef"})
	if r.Status != StatusUnknown {
		t.Errorf("zoomeye unverified code must be unknown, never invalid: %+v", r)
	}
}

func TestValidateHunterAndQuake(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != strings.Repeat("a", 40) {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"data":{"plan_name":"Free"}}`)
	}))
	defer h.Close()
	c := testClientFor(t, "hunter", h)
	r := c.Validate(context.Background(), "hunter", Entry{Value: strings.Repeat("a", 40)})
	if r.Status != StatusOK || !strings.Contains(r.Detail, "Free") {
		t.Errorf("hunter ok: %+v", r)
	}

	q := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-QuakeToken") != "0123456789abcdef0123456789abcdef" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"code":0,"data":{"username":"tester"}}`)
	}))
	defer q.Close()
	c2 := testClientFor(t, "quake", q)
	r = c2.Validate(context.Background(), "quake", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusOK {
		t.Errorf("quake code 0 must be ok: %+v", r)
	}
}

func TestValidateCriminalIP403IsUnknown(t *testing.T) {
	// /user/me is Starter-plan gated: 403 is ambiguous, never invalid.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
	}))
	defer srv.Close()
	c := testClientFor(t, "criminalip", srv)
	r := c.Validate(context.Background(), "criminalip", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusUnknown {
		t.Errorf("criminalip 403 must be unknown (plan-gated ambiguity), never invalid: %+v", r)
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("criminalip /user/me must be POST, got %s", r.Method)
		}
		fmt.Fprint(w, `{"data":{}}`)
	}))
	defer srv2.Close()
	c2 := testClientFor(t, "criminalip", srv2)
	r = c2.Validate(context.Background(), "criminalip", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusOK {
		t.Errorf("criminalip 200 must be ok: %+v", r)
	}
}

func TestValidateNoVerifierNeverMarksInvalid(t *testing.T) {
	c := DefaultClient()
	for _, id := range []string{"pdcp", "netlas", "cloud"} {
		e := Entry{Value: "0123456789abcdef0123456789abcdef"}
		if id == "pdcp" {
			e = Entry{Value: "01234567-89ab-cdef-0123-456789abcdef"}
		}
		r := c.Validate(context.Background(), id, e)
		if r.Status != StatusUnknown {
			t.Errorf("%s must be unknown (no verifier), got %+v", id, r)
		}
		if r.Status == StatusInvalid || r.Status == StatusExpired {
			t.Errorf("%s must never be marked invalid/expired without a verdict: %+v", id, r)
		}
	}
	r := c.Validate(context.Background(), "pdcp", Entry{Value: "01234567-89ab-cdef-0123-456789abcdef"})
	if !r.NeedsTool || !strings.Contains(r.Detail, "asnmap") {
		t.Errorf("pdcp must say validation needs asnmap: %+v", r)
	}
	r = c.Validate(context.Background(), "netlas", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if !strings.Contains(r.Detail, "not yet verified") {
		t.Errorf("netlas must say validator not yet verified: %+v", r)
	}
}

func TestValidateEmptyEntryIsMissing(t *testing.T) {
	c := DefaultClient()
	r := c.Validate(context.Background(), "shodan", Entry{})
	if r.Status != StatusMissing {
		t.Errorf("empty entry must be missing, got %+v", r)
	}
}

func TestValidateNeverLeaksValueInDetail(t *testing.T) {
	// A vendor that echoes the credential back in its error body
	// must still not leak it through Result.Detail.
	secret := "0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		fmt.Fprintf(w, `{"error":"bad key %s"}`, secret)
	}))
	defer srv.Close()
	c := testClientFor(t, "shodan", srv)
	r := c.Validate(context.Background(), "shodan", Entry{Value: secret})
	if strings.Contains(r.Detail, secret) {
		t.Errorf("Detail leaked the credential: %q", r.Detail)
	}
	// FOFA's errmsg path is the realistic echo risk.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"error":true,"errmsg":"key %s rejected"}`, secret)
	}))
	defer srv2.Close()
	c2 := testClientFor(t, "fofa", srv2)
	r = c2.Validate(context.Background(), "fofa", Entry{ID: "researcher@shikari-test.dev", Secret: secret})
	if r.Status != StatusInvalid {
		t.Errorf("fofa echoed-error must still be invalid: %+v", r)
	}
	if strings.Contains(r.Detail, secret) {
		t.Errorf("FOFA Detail leaked the credential: %q", r.Detail)
	}
}

func TestValidate429IsQuotaNotInvalid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(429)
	}))
	defer srv.Close()
	c := testClientFor(t, "shodan", srv)
	r := c.Validate(context.Background(), "shodan", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusQuotaExhausted {
		t.Errorf("429 must be quota_exhausted, not invalid: %+v", r)
	}
}
