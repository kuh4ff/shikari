package core

// NEXT55 DoRawExtract proofs: bare token= creation
// jawab transport Redact se mask ho kar hunter tak
// pahunchta hi nahi tha. Extract core ke andar raw body
// par chalta hai, sirf uska pair bahar aata hai;
// Result.Body aur capture exchange redacted hi rehte
// hain aur Redact/secretParamRe untouched hai (bare
// token= ab bhi har stored/logged roop me mask hai).

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNext55DoRawExtractBareTokenBodyStaysRedacted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
		_, _ = w.Write([]byte("access=view&token=labcreatedtoken&scope=read"))
	}))
	defer srv.Close()

	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100,
		AllowedMethods: []string{"GET", "HEAD", "POST"}})
	var captured []Exchange
	c.ExchangeSink = func(ex Exchange) { captured = append(captured, ex) }

	res, guestURL, tok, err := c.DoRawExtract("POST", srv.URL+"/api/chats/101/share",
		nil, []byte(`{}`), "application/json", true,
		func(body string) (string, string) {
			// Extractor raw body dekhta hai (core ke andar).
			if !strings.Contains(body, "token=labcreatedtoken") {
				return "", ""
			}
			return srv.URL + "/share/labcreatedtoken", "labcreatedtoken"
		})
	if err != nil {
		t.Fatalf("DoRawExtract: %v", err)
	}
	if tok != "labcreatedtoken" || !strings.HasSuffix(guestURL, "/share/labcreatedtoken") {
		t.Errorf("extract pair url=%q tok=%q", guestURL, tok)
	}
	if strings.Contains(res.Body, "labcreatedtoken") {
		t.Errorf("Result.Body leaks raw token: %q", res.Body)
	}
	if !strings.Contains(res.Body, "token=[REDACTED]") {
		t.Errorf("Result.Body not redacted as before: %q", res.Body)
	}
	if len(captured) != 1 {
		t.Fatalf("captured exchanges=%d want 1", len(captured))
	}
	if strings.Contains(captured[0].RespBody, "labcreatedtoken") {
		t.Errorf("capture RespBody leaks raw token: %q", captured[0].RespBody)
	}
	// Redact itself unchanged: bare token= still masked
	// everywhere it is applied (reports/logs/disk).
	if got := Redact("access=view&token=labcreatedtoken&scope=read"); strings.Contains(got, "labcreatedtoken") {
		t.Errorf("Redact weakened: %q", got)
	}
	if !LooksLikeSecret("token=labcreatedtoken") {
		t.Errorf("LooksLikeSecret no longer flags bare token=")
	}
}

// Bina approve write gate waisa hi: DoRawExtract POST
// bina approved ke refused, server tak kuch nahi gaya.
func TestNext55DoRawExtractApprovalGate(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("token=labcreatedtoken"))
	}))
	defer srv.Close()
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100,
		AllowedMethods: []string{"GET", "HEAD", "POST"}})
	_, _, _, err := c.DoRawExtract("POST", srv.URL+"/api/chats/101/share",
		nil, []byte(`{}`), "application/json", false,
		func(body string) (string, string) { return body, body })
	if err == nil || !strings.Contains(err.Error(), "approval gate") {
		t.Fatalf("bina approve err=%v want approval gate", err)
	}
	if hits != 0 {
		t.Errorf("server hits=%d want 0 bina approve", hits)
	}
}

// Panicking extractor: empty pair, redacted result,
// crash nahi, raw body bahar nahi.
func TestNext55DoRawExtractPanicSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("token=labcreatedtoken"))
	}))
	defer srv.Close()
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100,
		AllowedMethods: []string{"GET", "HEAD", "POST"}})
	res, a, b, err := c.DoRawExtract("POST", srv.URL+"/api/chats/101/share",
		nil, []byte(`{}`), "application/json", true,
		func(body string) (string, string) { panic("lab") })
	if err != nil {
		t.Fatalf("DoRawExtract panic case err: %v", err)
	}
	if a != "" || b != "" {
		t.Errorf("panic extract pair=%q/%q want empty", a, b)
	}
	if strings.Contains(res.Body, "labcreatedtoken") {
		t.Errorf("panic case Result.Body leaks: %q", res.Body)
	}
}

// Scope guard waisa hi extract path par bhi.
func TestNext55DoRawExtractScopeGuard(t *testing.T) {
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100,
		AllowedMethods: []string{"GET", "HEAD", "POST"}})
	_, _, _, err := c.DoRawExtract("POST", "http://example.com/api/share",
		nil, []byte(`{}`), "application/json", true,
		func(body string) (string, string) { return body, body })
	if err == nil || !strings.Contains(err.Error(), "scope guard") {
		t.Fatalf("out-of-scope err=%v want scope guard", err)
	}
}
