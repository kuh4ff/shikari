package authz

// Regression tests for the 2026-12-17 IDOR cookie audit
// (P0-1/P0-2; synthetic values only).

import (
	"strings"
	"testing"
	"time"

	"shikari/core/intercept"
)

func TestAuditParentDomainSessionHeaders(t *testing.T) {
	// Case 24: session host example.com, request api.example.com.
	sf := testSessionValue("test-b")
	cookies, auth := SessionHeaders(sf, "api.example.com")
	if cookies["session"] == "" || auth == "" {
		t.Fatalf("parent-domain lookup failed: cookies=%v auth-set=%v", cookies, auth != "")
	}
	// www capture host also covers api.
	sf.Hosts = map[string]intercept.SessionHost{
		"www.example.com": {Cookies: map[string]string{"session": "v"}},
	}
	cookies, _ = SessionHeaders(sf, "api.example.com:8443")
	if cookies["session"] != "v" {
		t.Fatalf("www->api lookup failed: %v", cookies)
	}
	// Sibling subdomain never matches; unrelated host neither.
	sf.Hosts = map[string]intercept.SessionHost{
		"other.example.com": {Cookies: map[string]string{"session": "v"}},
	}
	if cookies, _ := SessionHeaders(sf, "api.example.com"); len(cookies) != 0 {
		t.Fatalf("sibling subdomain must not match: %v", cookies)
	}
	if cookies, _ := SessionHeaders(sf, "evil-example.com"); len(cookies) != 0 {
		t.Fatalf("suffix-lookalike must not match: %v", cookies)
	}
}

func TestAuditArmHealthGate(t *testing.T) {
	// Case 25 shape: B session holds nothing for the request
	// host — buildSendParams must refuse, never guest-as-test-b.
	req := &intercept.RecordedRequest{
		ID: "req-arm", Ts: time.Now(), Method: "GET",
		URL: "https://api.example.com/api/orders/100", Host: "api.example.com",
		Path: "/api/orders/100", Headers: map[string]string{},
	}
	dead := &intercept.SessionFile{
		Account: "test-b",
		Hosts: map[string]intercept.SessionHost{
			"unrelated.example": {Cookies: map[string]string{"session": "v"}},
		},
	}
	_, note := buildSendParams(req, dead)
	if !strings.Contains(note, "arm unhealthy") || !strings.Contains(note, "guest arm refused") {
		t.Fatalf("unhealthy arm not refused: %q", note)
	}
	// Healthy parent-domain arm passes the gate with cookie set.
	good := testSessionValue("test-b")
	params, note := buildSendParams(req, good)
	if note != "" || !strings.Contains(params.Headers["Cookie"], "session=") {
		t.Fatalf("healthy arm: note=%q cookie-set=%v", note, params.Headers["Cookie"] != "")
	}
	// No-session arm stays explicitly guest (nil session).
	params, note = buildSendParams(req, nil)
	if note != "" || params.Headers["Cookie"] != "" {
		t.Fatalf("anon arm: note=%q params=%+v", note, params.Headers)
	}
}

func TestAuditJournalFingerprint(t *testing.T) {
	// Case 27: re-captured B changes the journal key.
	a := &intercept.SessionFile{Account: "test-b", Hosts: map[string]intercept.SessionHost{
		"example.com": {Cookies: map[string]string{"session": "login-1"}},
	}}
	b := &intercept.SessionFile{Account: "test-b", Hosts: map[string]intercept.SessionHost{
		"example.com": {Cookies: map[string]string{"session": "login-2"}},
	}}
	if sessionFingerprint(a) == sessionFingerprint(b) {
		t.Fatal("different session material must fingerprint differently")
	}
	if sessionFingerprint(a) != sessionFingerprint(a) {
		t.Fatal("fingerprint must be stable")
	}
	cell := SwapCell{Key: "t|test-b|GET|original|100", Arm: "test-b"}
	k1 := journalKey(cell, map[string]SwapArm{"test-b": {Name: "test-b", Fingerprint: sessionFingerprint(a)}})
	k2 := journalKey(cell, map[string]SwapArm{"test-b": {Name: "test-b", Fingerprint: sessionFingerprint(b)}})
	if k1 == k2 {
		t.Fatal("journal key must change with session fingerprint")
	}
}
