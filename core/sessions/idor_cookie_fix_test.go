package sessions

// Regression tests for the 2026-12-17 IDOR cookie audit
// (30 failing cases; synthetic values only).

import (
	"strings"
	"testing"
	"time"
)

func TestAuditSetCookieParse(t *testing.T) {
	// Case 1: single Set-Cookie value with attributes.
	got, err := ParseHeaderCookies("session=abc; Path=/; Domain=.example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly; Secure")
	if err != nil || len(got) != 1 {
		t.Fatalf("set-cookie attrs: got=%v err=%v", got, err)
	}
	if got[0].Domain != "example.com" || !got[0].HTTPOnly || !got[0].Secure || got[0].Expires == nil {
		t.Fatalf("attrs lost: %+v", got[0])
	}
	// Case 2: two Set-Cookie lines.
	got, err = ParseHeaderCookies("Set-Cookie: session=abc; Path=/; HttpOnly\nSet-Cookie: theme=dark; Path=/")
	if err != nil || len(got) != 2 {
		t.Fatalf("two set-cookie lines: got=%v err=%v", got, err)
	}
}

func TestAuditCurlAndHeadersBlock(t *testing.T) {
	// Case 3: curl paste extracts cookie, warns auth not stored.
	got, warnings, err := ParseHeaderCookiesWithWarnings("curl 'https://example.com/' -H 'Cookie: session=abc' -H 'Authorization: Bearer TOKSECRET'")
	if err != nil || len(got) != 1 || got[0].Value != "abc" {
		t.Fatalf("curl: got=%v err=%v", got, err)
	}
	if !strings.Contains(strings.Join(warnings, ";"), "Authorization") {
		t.Fatalf("curl auth warning missing: %v", warnings)
	}
	// DevTools headers block.
	got, err = ParseHeaderCookies("Accept: text/html\nCookie: session=abc; theme=dark\nUser-Agent: x")
	if err != nil || len(got) != 2 {
		t.Fatalf("headers block: got=%v err=%v", got, err)
	}
	// Authorization-only: refused, secret never echoed.
	_, err = ParseHeaderCookies("Authorization: Bearer TOKSECRET")
	if err == nil || strings.Contains(err.Error(), "TOKSECRET") {
		t.Fatalf("auth-only must fail without echo: %v", err)
	}
}

func TestAuditBOMEmptyDupQuoted(t *testing.T) {
	// Case 4: BOM JSON.
	got, err := ParseCookies([]byte("\ufeff{\"name\":\"session\",\"value\":\"abc\"}"))
	if err != nil || len(got) != 1 {
		t.Fatalf("BOM: got=%v err=%v", got, err)
	}
	// Case 5: cleared cookie skipped with warning.
	got, warnings, err := ParseHeaderCookiesWithWarnings("session=abc; cleared=; theme=dark")
	if err != nil || len(got) != 2 || len(warnings) == 0 {
		t.Fatalf("empty skip: got=%v warn=%v err=%v", got, warnings, err)
	}
	// Case 6: quoted semicolon + comma value preserved.
	got, err = ParseHeaderCookies(`session="a;b"; other=abc,def`)
	if err != nil || len(got) != 2 || got[0].Value != "a;b" || got[1].Value != "abc,def" {
		t.Fatalf("quoted/comma: got=%v err=%v", got, err)
	}
	// Case 7: duplicate last wins, one cookie.
	got, warnings, err = ParseHeaderCookiesWithWarnings("session=old; session=new")
	if err != nil || len(got) != 1 || got[0].Value != "new" || len(warnings) == 0 {
		t.Fatalf("dup: got=%v warn=%v err=%v", got, warnings, err)
	}
}

func TestAuditJSONHostOnlySameSiteMsExpiry(t *testing.T) {
	// Case 8: hostOnly not sent to subdomain.
	got, err := ParseCookies([]byte(`[{"name":"s","value":"v","domain":"example.com","hostOnly":true}]`))
	if err != nil {
		t.Fatal(err)
	}
	sess := Session{Role: "test-a", Cookies: got}
	if h := sess.HeaderForURL("https://api.example.com/"); h != "" {
		t.Fatalf("hostOnly leaked to subdomain: %q", h)
	}
	if h := sess.HeaderForURL("https://example.com/"); h == "" {
		t.Fatal("hostOnly must ride to exact host")
	}
	// Case 9: sameSite no_restriction -> none; unspecified -> "".
	got, err = ParseCookies([]byte(`[{"name":"s","value":"v","sameSite":"no_restriction"},{"name":"t","value":"w","sameSite":"unspecified"}]`))
	if err != nil || got[0].SameSite != "none" || got[1].SameSite != "" {
		t.Fatalf("sameSite: got=%+v err=%v", got, err)
	}
	// Case 10: millisecond expiry normalised.
	got, err = ParseCookies([]byte(`[{"name":"s","value":"v","expires":1893456000000}]`))
	if err != nil || got[0].Expires == nil || got[0].Expires.Unix() != 1893456000 {
		t.Fatalf("ms expiry: got=%+v err=%v", got, err)
	}
	// Unknown key warned, not silent.
	_, warnings, err := ParseCookiesWithWarnings([]byte(`[{"name":"s","value":"v","bogusKey":1}]`))
	if err != nil || !strings.Contains(strings.Join(warnings, ";"), "bogusKey") {
		t.Fatalf("unknown key: warn=%v err=%v", warnings, err)
	}
}

func TestAuditErrorNeverEchoesSecret(t *testing.T) {
	// Case 11: bare token paste.
	tok := "eyJhbGciOiJIUzI1NiJ9SECRETTOKENVALUE"
	_, err := ParseHeaderCookies(tok)
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("bare token error echoes secret: %v", err)
	}
	_, err = ParseCookies([]byte("session=" + tok + "; " + tok))
	// One good cookie + one bare item: good kept, warning only.
	if err != nil {
		t.Fatalf("mixed paste should keep good cookie: %v", err)
	}
}

func TestAuditDistinctByAuthCookieHash(t *testing.T) {
	// Case 17: full header vs auth-cookie-only, same login.
	a := Session{Role: "test-a", Target: "example.com", Cookies: []Cookie{
		{Name: "session", Value: "same-login", Path: "/"},
		{Name: "_ga", Value: "analytics-1", Path: "/"},
	}}
	b := Session{Role: "test-b", Target: "example.com", Cookies: []Cookie{
		{Name: "session", Value: "same-login", Path: "/"},
	}}
	if !SameAccount(a, b) {
		t.Fatal("auth-cookie-only vs full header must read same account")
	}
	if conflict := DistinctConflict([]Session{a}, b); conflict != "test-a" {
		t.Fatalf("distinct conflict = %q, want test-a", conflict)
	}
	// Extra analytics cookie on re-capture: still same.
	b2 := Session{Role: "test-b", Target: "example.com", Cookies: []Cookie{
		{Name: "session", Value: "same-login", Path: "/"},
		{Name: "_ga", Value: "analytics-2", Path: "/"},
	}}
	if !SameAccount(a, b2) {
		t.Fatal("extra analytics cookie must not fake distinctness")
	}
	// Genuinely different login: distinct.
	c := Session{Role: "test-b", Target: "example.com", Cookies: []Cookie{
		{Name: "session", Value: "other-login", Path: "/"},
	}}
	if SameAccount(a, c) {
		t.Fatal("different auth value must be distinct")
	}
	if DistinctPairCount([]Session{a, b}, "example.com") != 1 {
		t.Fatal("distinct count must dedup by auth cookie")
	}
}

func TestAuditCaptureGateDomain(t *testing.T) {
	// Case 16: wrong-domain cookies FAIL at capture.
	sess := Session{Role: "test-a", Cookies: []Cookie{
		{Name: "session", Value: "v", Domain: "other.com", Path: "/"},
	}}
	if err := ValidateCapture(sess, "example.com", nil); err == nil {
		t.Fatal("wrong-domain capture must FAIL")
	}
	// Subdomain cookie under target: sendable.
	sess.Cookies[0].Domain = "api.example.com"
	if err := ValidateCapture(sess, "example.com", nil); err != nil {
		t.Fatalf("subdomain cookie must pass gate: %v", err)
	}
	// Case 15 shape: JSON target contradicts capture target.
	sess.Target = "a.example.com"
	sess.Cookies[0].Domain = "a.example.com"
	if err := ValidateCapture(sess, "b.example.com", nil); err == nil {
		t.Fatal("target conflict must FAIL, never silent rebind")
	}
	// JSON target preserved by parser.
	parsed, err := ParseSessionInput([]byte(`{"role":"test-a","target":"a.example.com","cookies":[{"name":"session","value":"v","domain":"a.example.com"}]}`), "test-a")
	if err != nil || parsed.Target != "a.example.com" {
		t.Fatalf("json target lost: %+v err=%v", parsed, err)
	}
}

func TestAuditExpiredAuthCookieDecides(t *testing.T) {
	// Case 20: auth expired + analytics future -> expired.
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(365 * 24 * time.Hour)
	sess := Session{Role: "test-a", Cookies: []Cookie{
		{Name: "session", Value: "v", Expires: &past},
		{Name: "_ga", Value: "x", Expires: &future},
	}}
	if !sess.Expired() {
		t.Fatal("dead auth cookie + live analytics must read expired")
	}
	// Auth session-cookie (no expiry) + expired analytics: live.
	sess.Cookies[0].Expires = nil
	sess.Cookies[1].Expires = &past
	if sess.Expired() {
		t.Fatal("expired analytics must not kill session-cookie auth")
	}
}

func TestAuditLiveCheckGuestControl(t *testing.T) {
	// Case 21: authed 403, guest 403 (WAF) -> unknown.
	probe := func(url, header string) (int, error) {
		if strings.Contains(url, "/api/user/me") {
			return 403, nil
		}
		return 200, nil
	}
	res := LiveCheck(probe, "https://example.com", Session{Role: "test-a", Target: "example.com", Cookies: []Cookie{{Name: "session", Value: "v", Path: "/"}}})
	if res.State != Unknown {
		t.Fatalf("403 both sides: want unknown, got %+v", res)
	}
	// Case 22: authed redirect, guest not redirected -> expired.
	probe2 := func(url, header string) (int, error) {
		if strings.Contains(url, "/api/user/me") {
			if header != "" {
				return 302, nil
			}
			return 401, nil
		}
		return 200, nil
	}
	res = LiveCheck(probe2, "https://example.com", Session{Role: "test-a", Target: "example.com", Cookies: []Cookie{{Name: "session", Value: "v", Path: "/"}}})
	if res.State != Expired {
		t.Fatalf("bounce-to-login: want expired, got %+v", res)
	}
}

func TestAuditLiveSessionsTargetKeyed(t *testing.T) {
	// Case 23: expired test-a@t1 must not drop test-a@t2.
	sessions := []Session{
		{Role: "test-a", Target: "t1.example", Cookies: []Cookie{{Name: "s", Value: "1"}}},
		{Role: "test-a", Target: "t2.example", Cookies: []Cookie{{Name: "s", Value: "2"}}},
	}
	results := []LiveResult{
		{Role: "test-a", Target: "t1.example", State: Expired},
		{Role: "test-a", Target: "t2.example", State: Live},
	}
	live := LiveSessions(sessions, results)
	if len(live) != 1 || live[0].Target != "t2.example" {
		t.Fatalf("target-keyed live filter: %+v", live)
	}
}

func TestAuditNormalizeTargetIPv6(t *testing.T) {
	if got := NormalizeTarget("::1"); got != "::1" {
		t.Fatalf("bare IPv6 mangled: %q", got)
	}
	if got := NormalizeTarget("[::1]:8080"); got != "::1" {
		t.Fatalf("bracketed IPv6: %q", got)
	}
	if got := NormalizeTarget("Example.COM:8443"); got != "example.com" {
		t.Fatalf("host:port: %q", got)
	}
}

func TestAuditSelectPairDistinctPeer(t *testing.T) {
	live := []Session{
		{Role: "test-c", Cookies: []Cookie{{Name: "session", Value: "c-login"}}},
		{Role: "test-admin", Cookies: []Cookie{{Name: "session", Value: "admin-login"}}},
		{Role: "test-a", Cookies: []Cookie{{Name: "session", Value: "a-login"}}},
		{Role: "test-b", Cookies: []Cookie{{Name: "session", Value: "b-login"}}},
	}
	sel, err := SelectPair(live)
	if err != nil || live[sel.A].Role != "test-a" || live[sel.B].Role != "test-b" {
		t.Fatalf("pair must be test-a/test-b: %+v err=%v", sel, err)
	}
	// Same login twice: no pair.
	same := []Session{
		{Role: "test-a", Cookies: []Cookie{{Name: "session", Value: "x"}}},
		{Role: "test-b", Cookies: []Cookie{{Name: "session", Value: "x"}, {Name: "_ga", Value: "y"}}},
	}
	if _, err := SelectPair(same); err == nil {
		t.Fatal("same-account pair must be refused")
	}
}
