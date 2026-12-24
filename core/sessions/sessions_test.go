package sessions

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseHeaderCookies(t *testing.T) {
	got, err := ParseHeaderCookies("session=abc123; other=xyz")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "session" || got[0].Value != "abc123" || got[1].Name != "other" {
		t.Fatalf("bad parse: %+v", got)
	}
	if got, err := ParseHeaderCookies("Cookie: session=abc123"); err != nil || len(got) != 1 {
		t.Fatalf("Cookie: prefix: got=%v err=%v", got, err)
	}
	if _, err := ParseHeaderCookies("novalue"); err == nil {
		t.Fatal("bare token without = must be rejected")
	}
	if _, err := ParseHeaderCookies(""); err == nil {
		t.Fatal("empty input must be rejected")
	}
	if _, err := ParseHeaderCookies("bad name=v"); err == nil {
		t.Fatal("space in cookie name must be rejected")
	}
}

func TestParseCookiesJSON(t *testing.T) {
	got, err := ParseCookies([]byte(`[{"name":"s","value":"v1","domain":"example.com","path":"/","expires":"2027-01-01T00:00:00Z"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Domain != "example.com" || got[0].Expires == nil || got[0].Expires.Year() != 2027 {
		t.Fatalf("bad JSON cookie parse: %+v", got[0])
	}
	got, err = ParseCookies([]byte(`{"name":"s","value":"v2","expires":1893456000}`))
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Expires == nil || got[0].Expires.Unix() != 1893456000 {
		t.Fatalf("unix expiry not parsed: %+v", got[0])
	}
	if _, err := ParseCookies([]byte(`[{"name":"s"}]`)); err == nil {
		t.Fatal("cookie without value must be rejected")
	}
	if _, err := ParseCookies([]byte(`{"foo":1}`)); err == nil {
		t.Fatal("JSON with no cookie keys must be rejected")
	}
	if _, err := ParseCookies([]byte(`42`)); err == nil {
		t.Fatal("bare JSON number must be rejected")
	}
	if _, err := ParseCookies([]byte(`[{"name":"s","value":"v","expires":"not-a-date"}]`)); err == nil {
		t.Fatal("bad expiry must be rejected")
	}
}

func TestParseSessionInputRoleMismatch(t *testing.T) {
	if _, err := ParseSessionInput([]byte(`{"role":"test-b","cookies":[{"name":"s","value":"v"}]}`), "test-a"); err == nil {
		t.Fatal("JSON role disagreeing with --role must be rejected")
	}
	sess, err := ParseSessionInput([]byte(`{"role":"test-a","cookies":[{"name":"s","value":"v"}]}`), "test-a")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Role != "test-a" || len(sess.Cookies) != 1 {
		t.Fatalf("bad session: %+v", sess)
	}
}

func TestParseSessionsFileFormats(t *testing.T) {
	legacy := `[{"role":"test-a","cookie":"s=aaa"},{"role":"test-b","cookie":"s=bbb"}]`
	got, err := ParseSessionsFile([]byte(legacy))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Cookies[0].Value != "aaa" {
		t.Fatalf("legacy parse: %+v", got)
	}
	v1 := `{"version":1,"sessions":[{"role":"test-a","cookies":[{"name":"s","value":"aaa","domain":"example.com"}]}]}`
	got, err = ParseSessionsFile([]byte(v1))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Cookies[0].Domain != "example.com" {
		t.Fatalf("v1 parse: %+v", got)
	}
	if _, err := ParseSessionsFile([]byte(`[{"role":"test-a","cookies":[{"name":"s","value":"v"}]},{"role":"test-a","cookies":[{"name":"s","value":"w"}]}]`)); err == nil {
		t.Fatal("duplicate roles must be rejected")
	}
	if _, err := ParseSessionsFile([]byte(`not json`)); err == nil {
		t.Fatal("plain text file must be rejected")
	}
}

func TestStoreRoundTrip0600(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "config", "sessions.json"))
	sess := Session{Role: "test-a", Cookies: []Cookie{{Name: "s", Value: "secret-value", Path: "/"}}}
	if err := st.Add(sess); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(st.Path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no Unix permission bits (files report 0666),
	// so the 0600 mode assertion is Unix-only. (plan/81)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("store mode = %o, want 0600", info.Mode().Perm())
	}
	// The stored value must round-trip, and the masked view must
	// never contain the value.
	got, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Header() != "s=secret-value" {
		t.Fatalf("round trip: %+v", got)
	}
	view := got[0].View()
	if strings.Contains(string(mustJSON(view)), "secret-value") {
		t.Fatal("masked view leaks the cookie value")
	}
	if view.Cookies[0].Hash != Hash("secret-value") {
		t.Fatalf("hash mismatch: %s", view.Cookies[0].Hash)
	}
	// Replace same role, then remove.
	if err := st.Add(Session{Role: "test-a", Cookies: []Cookie{{Name: "s", Value: "v2", Path: "/"}}}); err != nil {
		t.Fatal(err)
	}
	got, _ = st.Load()
	if got[0].Header() != "s=v2" {
		t.Fatalf("replace: %+v", got)
	}
	found, err := st.Remove("test-a")
	if err != nil || !found {
		t.Fatalf("remove: found=%v err=%v", found, err)
	}
	got, _ = st.Load()
	if len(got) != 0 {
		t.Fatalf("after remove: %+v", got)
	}
	// A wide-mode file is refused.
	wide := filepath.Join(dir, "wide.json")
	if err := os.WriteFile(wide, []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(wide).Load(); err == nil {
		t.Fatal("0644 sessions file must be refused")
	}
	// Missing file is not an error.
	got, err = NewStore(filepath.Join(dir, "nope.json")).Load()
	if err != nil || got != nil {
		t.Fatalf("missing file: got=%v err=%v", got, err)
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestSessionExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	if (Session{Cookies: []Cookie{{Name: "s", Value: "v", Expires: &past}}}).Expired() != true {
		t.Fatal("past expiry must count as expired")
	}
	if (Session{Cookies: []Cookie{{Name: "s", Value: "v", Expires: &future}}}).Expired() {
		t.Fatal("future expiry must not count as expired")
	}
	if (Session{Cookies: []Cookie{{Name: "s", Value: "v"}}}).Expired() {
		t.Fatal("no expiry must not count as expired")
	}
}

func TestLiveCheck(t *testing.T) {
	probe := func(url, header string) (int, error) {
		if strings.Contains(url, "/api/user/me") {
			if strings.Contains(header, "good") {
				return 200, nil
			}
			return 401, nil
		}
		return 200, nil
	}
	live := LiveCheck(probe, "https://example.com", Session{Role: "test-a", Target: "example.com", Cookies: []Cookie{{Name: "s", Value: "good", Path: "/"}}})
	if live.State != Live {
		t.Fatalf("want live, got %+v", live)
	}
	dead := LiveCheck(probe, "https://example.com", Session{Role: "test-b", Target: "example.com", Cookies: []Cookie{{Name: "s", Value: "bad", Path: "/"}}})
	if dead.State != Expired {
		t.Fatalf("want expired, got %+v", dead)
	}
	if strings.Contains(dead.Note, "bad") || strings.Contains(live.Note, "good") {
		t.Fatal("live-check notes must not contain cookie values")
	}
	// Unknown: /api/user/me answers 500, homepage 200.
	probe500 := func(url, header string) (int, error) {
		if strings.Contains(url, "/api/user/me") {
			return 500, nil
		}
		return 200, nil
	}
	unk := LiveCheck(probe500, "https://example.com", Session{Role: "test-a", Target: "example.com", Cookies: []Cookie{{Name: "s", Value: "v", Path: "/"}}})
	if unk.State != Unknown {
		t.Fatalf("want unknown, got %+v", unk)
	}
	// Past expiry short-circuits to expired without probing.
	called := false
	probeNope := func(url, header string) (int, error) { called = true; return 200, nil }
	past := time.Now().Add(-time.Hour)
	exp := LiveCheck(probeNope, "https://example.com", Session{Role: "test-a", Cookies: []Cookie{{Name: "s", Value: "v", Expires: &past}}})
	if exp.State != Expired || called {
		t.Fatalf("past expiry must short-circuit: %+v called=%v", exp, called)
	}
}

func TestLiveCheckAllAndFilter(t *testing.T) {
	probe := func(url, header string) (int, error) {
		if strings.Contains(header, "good") {
			return 200, nil
		}
		if header == "" {
			return 401, nil // guest control differs from dead session
		}
		return 403, nil
	}
	sessions := []Session{
		{Role: "test-a", Target: "example.com", Cookies: []Cookie{{Name: "s", Value: "good", Path: "/"}}},
		{Role: "test-b", Target: "example.com", Cookies: []Cookie{{Name: "s", Value: "bad", Path: "/"}}},
	}
	results := LiveCheckAll(probe, "https://example.com", sessions)
	if len(results) != 2 || results[0].State != Live || results[1].State != Expired {
		t.Fatalf("results: %+v", results)
	}
	if got := ExpiredRoles(results); len(got) != 1 || got[0] != "test-b@example.com" {
		t.Fatalf("expired roles: %v", got)
	}
	live := LiveSessions(sessions, results)
	if len(live) != 1 || live[0].Role != "test-a" {
		t.Fatalf("live filter: %+v", live)
	}
}

func TestSelectPairRuleEngine(t *testing.T) {
	live := []Session{{Role: "test-a"}, {Role: "test-b"}, {Role: "test-c"}}
	sel, err := SelectPair(live)
	if err != nil {
		t.Fatal(err)
	}
	if sel.A != 0 || sel.B != 1 || sel.Via != "rule-engine" {
		t.Fatalf("selection: %+v", sel)
	}
	if _, err := SelectPair(live[:1]); err == nil {
		t.Fatal("one session must not select a pair")
	}
	if pairs := AllPairs(live); len(pairs) != 3 {
		t.Fatalf("all pairs of 3 = 3, got %v", pairs)
	}
}

func TestSelectPairWithPlanner(t *testing.T) {
	live := []Session{{Role: "test-a"}, {Role: "test-b"}, {Role: "test-admin"}}
	// AI picks admin as B with a reason.
	sel, err := SelectPairWithPlanner(live, func(roles []string) (int, int, string, error) {
		if len(roles) != 3 || roles[2] != "test-admin" {
			t.Errorf("planner saw roles %v", roles)
		}
		return 0, 2, "admin is the escalation target for this run", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if sel.A != 0 || sel.B != 2 || sel.Via != "ai-planner" || sel.Reason == "" {
		t.Fatalf("ai selection: %+v", sel)
	}
	// Planner error falls back to the rule engine, recorded.
	sel, err = SelectPairWithPlanner(live, func(roles []string) (int, int, string, error) {
		return 0, 0, "", fmt.Errorf("model unreachable")
	})
	if err != nil {
		t.Fatal(err)
	}
	if sel.Via != "ai-planner-fallback" || sel.A != 0 || sel.B != 1 {
		t.Fatalf("fallback selection: %+v", sel)
	}
	if !strings.Contains(sel.Reason, "model unreachable") {
		t.Fatalf("fallback reason must name the cause: %s", sel.Reason)
	}
	// Invalid indices fall back too.
	sel, _ = SelectPairWithPlanner(live, func(roles []string) (int, int, string, error) {
		return 1, 1, "same session", nil
	})
	if sel.Via != "ai-planner-fallback" {
		t.Fatalf("same-index answer must fall back: %+v", sel)
	}
	// Nil planner is the rule engine.
	sel, _ = SelectPairWithPlanner(live, nil)
	if sel.Via != "rule-engine" {
		t.Fatalf("nil planner: %+v", sel)
	}
}

func TestCLIPrompter(t *testing.T) {
	p := &CLIPrompter{In: strings.NewReader("session= fresh123 \n"), Out: nil}
	sess, err := p.PromptForSession("test-a")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Role != "test-a" || sess.Header() != "session=fresh123" {
		t.Fatalf("prompted session: %+v", sess)
	}
	p2 := &CLIPrompter{In: strings.NewReader("   "), Out: nil}
	if _, err := p2.PromptForSession("test-a"); err == nil {
		t.Fatal("empty paste must be rejected")
	}
	p3 := &CLIPrompter{In: nil}
	if _, err := p3.PromptForSession("test-a"); err == nil {
		t.Fatal("nil input must return ErrPromptNeeded")
	} else if _, ok := err.(*ErrPromptNeeded); !ok {
		t.Fatalf("nil input error must be ErrPromptNeeded, got %T", err)
	}
}

func TestBaseURLFor(t *testing.T) {
	if BaseURLFor("127.0.0.1") != "http://127.0.0.1" {
		t.Fatal("loopback must be http")
	}
	if BaseURLFor("example.com") != "https://example.com" {
		t.Fatal("public host must be https")
	}
}
