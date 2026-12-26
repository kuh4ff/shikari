package sessions

import (
	"strings"
	"testing"
	"time"
)

// Structured-session send path must obey Secure/expiry too
// (hostOnly already did): a Secure cookie never rides http
// (loopback twin excepted), an expired cookie never rides.
func TestNext7HeaderForURLSecureAndExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	s := Session{Role: "test-a", Target: "example.test", Cookies: []Cookie{
		{Name: "secure_sess", Value: "s1", Domain: "example.test", Path: "/", Secure: true, FlagsKnown: true},
		{Name: "expired_sess", Value: "e1", Domain: "example.test", Path: "/", Expires: &past, FlagsKnown: true},
		{Name: "plain_sess", Value: "p1", Domain: "example.test", Path: "/", FlagsKnown: true},
	}}
	httpHdr := s.HeaderForURL("http://example.test/account")
	if strings.Contains(httpHdr, "secure_sess") || strings.Contains(httpHdr, "expired_sess") {
		t.Fatalf("http header leaks secure/expired: %q", httpHdr)
	}
	if !strings.Contains(httpHdr, "plain_sess=p1") {
		t.Fatalf("plain cookie missing: %q", httpHdr)
	}
	httpsHdr := s.HeaderForURL("https://example.test/account")
	if !strings.Contains(httpsHdr, "secure_sess=s1") || strings.Contains(httpsHdr, "expired_sess") {
		t.Fatalf("https header wrong: %q", httpsHdr)
	}
	// HeaderFor (host only, no scheme): expired still excluded.
	if h := s.HeaderFor("example.test"); strings.Contains(h, "expired_sess") {
		t.Fatalf("HeaderFor leaks expired: %q", h)
	}
	// Loopback twin: Secure rides http://127.0.0.1 (trustworthy).
	twin := Session{Role: "test-a", Target: "127.0.0.1", Cookies: []Cookie{
		{Name: "twin_sess", Value: "t1", Domain: "127.0.0.1", Path: "/", Secure: true, FlagsKnown: true},
	}}
	if h := twin.HeaderForURL("http://127.0.0.1:18080/account"); !strings.Contains(h, "twin_sess=t1") {
		t.Fatalf("loopback twin secure cookie blocked: %q", h)
	}
}
