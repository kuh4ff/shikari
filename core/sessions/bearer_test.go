package sessions

import (
	"strings"
	"testing"
)

func TestBearerCaptureShapes(t *testing.T) {
	cases := []string{
		"Authorization: Bearer tok-aaa-111",
		"curl 'https://api.example.com/me' -H 'Authorization: Bearer tok-aaa-111'",
		`{"authorization":"Bearer tok-aaa-111"}`,
		`{"access_token":"tok-aaa-111"}`,
		`{"headers":{"Authorization":"Bearer tok-aaa-111"}}`,
		"Cookie: session=abc\nAuthorization: Bearer tok-aaa-111",
	}
	for _, in := range cases {
		sess, _, err := ParseSessionInputWithWarnings([]byte(in), "test-a")
		if err != nil {
			t.Fatalf("input %q: %v", in[:20], err)
		}
		if sess.Headers["Authorization"] != "Bearer tok-aaa-111" {
			t.Fatalf("input %q: headers %v", in[:20], sess.HeaderHashes())
		}
		if strings.Contains(sess.View().Headers["Authorization"], "tok-") {
			t.Fatal("view leaks token")
		}
	}
}

func TestBearerDistinctAndSameIdentity(t *testing.T) {
	a := Session{Role: "test-a", Headers: map[string]string{"Authorization": "Bearer one"}}
	b := Session{Role: "test-b", Headers: map[string]string{"Authorization": "Bearer one"}}
	if !SameAccount(a, b) {
		t.Fatal("same bearer must be same account")
	}
	b.Headers["Authorization"] = "Bearer two"
	if SameAccount(a, b) {
		t.Fatal("different bearer must be distinct")
	}
	a.IdentityHash, b.IdentityHash = "abc123", "abc123"
	if !SameAccount(a, b) {
		t.Fatal("same identity hash must be same principal")
	}
	if err := ValidateCapture(b, "example.com", []Session{a}); err == nil {
		t.Fatal("capture gate must refuse same identity")
	}
}

func TestMarkerAndIdentityFingerprint(t *testing.T) {
	m := GenerateMarker("test-a")
	if !strings.HasPrefix(m, "shikari-marker-test-a-") {
		t.Fatalf("marker shape %s", m)
	}
	f1 := IdentityFingerprint(`{"id":7,"email":"a@x.io","csrf":"zzz","ts":"2026-12-17T10:00:00Z"}`)
	f2 := IdentityFingerprint(`{"id":7,"email":"a@x.io","csrf":"yyy","ts":"2026-12-17T11:00:00Z"}`)
	f3 := IdentityFingerprint(`{"id":8,"email":"b@x.io"}`)
	if f1 == "" || f1 != f2 || f1 == f3 {
		t.Fatalf("fingerprints %s %s %s", f1, f2, f3)
	}
	if IdentityFingerprint("{}") != "" {
		t.Fatal("empty identity must be unknown")
	}
}
