package sessions

// Cookie fix round tests (3 Dec 2026): G1 Cookie-Editor
// adapter, G2 domain/path enforcement, G6 live-check fallback
// routes, per-site identification (static ranking + live
// ablation), G3 whole-file add, G7 Windows ACL note. All dummy
// cookie values only — invented for these tests, never real.
import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func mustParseCookies(t *testing.T, js string) []Cookie {
	t.Helper()
	got, err := ParseCookies([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// --- G1: Cookie-Editor adapter ---

func TestCookieFixEditorExpirationDate(t *testing.T) {
	got := mustParseCookies(t, `[{"name":"audit-one","value":"audit-dummy-value-001","domain":"hostinger.com","path":"/","expirationDate":1893456000,"httpOnly":true,"secure":true,"sameSite":"lax"}]`)
	c := got[0]
	if c.Expires == nil || c.Expires.Unix() != 1893456000 {
		t.Fatalf("expirationDate must be kept as expiry, got %+v", c.Expires)
	}
	if !c.HTTPOnly || !c.Secure || c.SameSite != "lax" || !c.FlagsKnown {
		t.Fatalf("flags must be kept: %+v", c)
	}
	// Past expirationDate makes the session expired, no probe.
	sess := Session{Role: "test-a", Cookies: mustParseCookies(t, `[{"name":"audit-old","value":"audit-dummy-old","domain":"hostinger.com","path":"/","expirationDate":1700000000}]`)}
	if !sess.Expired() {
		t.Fatal("past expirationDate must count as expired")
	}
	// storeId / hostOnly are browser bookkeeping: ignored, not
	// an error, and the cookie still parses.
	got = mustParseCookies(t, `[{"name":"audit-s","value":"audit-dummy-s","storeId":"0","hostOnly":true}]`)
	if len(got) != 1 || got[0].Name != "audit-s" {
		t.Fatalf("storeId/hostOnly must be ignored, got %+v", got)
	}
}

func TestCookieFixEditorContradictions(t *testing.T) {
	// expires and expirationDate disagreeing -> reject.
	if _, err := ParseCookies([]byte(`[{"name":"s","value":"v","expires":"2027-01-01T00:00:00Z","expirationDate":1893456001}]`)); err == nil {
		t.Fatal("contradictory expires vs expirationDate must be rejected")
	}
	// Agreeing (same instant, both forms) -> accept.
	got := mustParseCookies(t, `[{"name":"s","value":"v","expires":"2027-01-01T00:00:00Z","expirationDate":1798761600}]`)
	if got[0].Expires == nil || got[0].Expires.Unix() != 1798761600 {
		t.Fatalf("agreeing expiries must parse, got %+v", got[0].Expires)
	}
	// session:true + any expiry present -> reject.
	if _, err := ParseCookies([]byte(`[{"name":"s","value":"v","session":true,"expirationDate":1798761600}]`)); err == nil {
		t.Fatal("session:true + expirationDate must be rejected")
	}
	if _, err := ParseCookies([]byte(`[{"name":"s","value":"v","session":true,"expires":"2027-01-01T00:00:00Z"}]`)); err == nil {
		t.Fatal("session:true + expires must be rejected")
	}
	// session:true alone is fine.
	got = mustParseCookies(t, `[{"name":"s","value":"v","session":true}]`)
	if !got[0].SessionCookie {
		t.Fatalf("session:true must be kept: %+v", got[0])
	}
	// expirationDate as a string is not a Cookie-Editor shape.
	if _, err := ParseCookies([]byte(`[{"name":"s","value":"v","expirationDate":"2027-01-01"}]`)); err == nil {
		t.Fatal("string expirationDate must be rejected")
	}
}

func TestCookieFixSameSiteNormalisation(t *testing.T) {
	got := mustParseCookies(t, `[{"name":"s","value":"v","sameSite":"LAX"}]`)
	if got[0].SameSite != "lax" {
		t.Fatalf("sameSite must normalise to lax, got %q", got[0].SameSite)
	}
	got = mustParseCookies(t, `[{"name":"s","value":"v","sameSite":"None"}]`)
	if got[0].SameSite != "none" {
		t.Fatalf("sameSite must normalise to none, got %q", got[0].SameSite)
	}
	if _, err := ParseCookies([]byte(`[{"name":"s","value":"v","sameSite":"bogus"}]`)); err == nil {
		t.Fatal("unknown sameSite must be rejected, not coerced")
	}
}

func TestCookieFixFlagsKnown(t *testing.T) {
	// Raw-header paste: no flags by construction.
	got, err := ParseHeaderCookies("audit-h1=audit-dummy-h1")
	if err != nil {
		t.Fatal(err)
	}
	if got[0].FlagsKnown {
		t.Fatal("raw-header cookies must have FlagsKnown=false")
	}
	// Plain JSON object without flag keys: also unknown.
	got = mustParseCookies(t, `[{"name":"s","value":"v"}]`)
	if got[0].FlagsKnown {
		t.Fatal("JSON cookie without flag keys must have FlagsKnown=false")
	}
}

// --- G2: domain/path enforcement on send ---

func TestCookieFixHeaderForURL(t *testing.T) {
	sess := Session{Role: "test-a", Cookies: []Cookie{
		{Name: "audit-a", Value: "audit-dummy-a", Domain: "hostinger.com", Path: "/"},
		{Name: "audit-b", Value: "audit-dummy-b", Domain: "evil.example", Path: "/"},
		{Name: "audit-c", Value: "audit-dummy-c", Path: "/"},
		{Name: "audit-d", Value: "audit-dummy-d", Domain: "hostinger.com", Path: "/api"},
		{Name: "audit-e", Value: "audit-dummy-e", Domain: ".hostinger.com", Path: "/"},
	}}
	h := sess.HeaderForURL("https://www.hostinger.com/api/user/me")
	// Bugs lane C: domainless cookie in an UNBOUND session has
	// no provable owner host and never rides (was: included).
	if strings.Contains(h, "audit-c=") {
		t.Fatalf("domainless unbound cookie must not ride, got %q", h)
	}
	for _, want := range []string{"audit-a=", "audit-d=", "audit-e="} {
		if !strings.Contains(h, want) {
			t.Fatalf("api URL header must carry %s, got %q", want, h)
		}
	}
	if strings.Contains(h, "audit-b=") {
		t.Fatalf("another domain's cookie must not ride to the target, got %q", h)
	}
	h = sess.HeaderForURL("https://www.hostinger.com/")
	if strings.Contains(h, "audit-d=") {
		t.Fatalf("path /api cookie must not ride to /, got %q", h)
	}
	if strings.Contains(h, "audit-b=") {
		t.Fatalf("foreign cookie must not ride to /, got %q", h)
	}
	h = sess.HeaderForURL("https://evil.example/")
	if !strings.Contains(h, "audit-b=") || strings.Contains(h, "audit-c=") {
		t.Fatalf("evil.example header must carry only its own domain cookie, got %q", h)
	}
	// Bound session sends nothing at another target, and its
	// domainless cookie rides only at the bound host.
	bound := sess
	bound.Target = "hostinger.com"
	if h := bound.HeaderForURL("https://evil.example/"); h != "" {
		t.Fatalf("bound session must send nothing at other target, got %q", h)
	}
	if h := bound.HeaderForURL("https://www.hostinger.com/"); !strings.Contains(h, "audit-c=") {
		t.Fatalf("bound domainless cookie must ride at bound host, got %q", h)
	}
	if h := bound.HeaderForURL("://unparseable"); h != "" {
		t.Fatalf("unparseable URL must send nothing, got %q", h)
	}
	if strings.Contains(h, "audit-a=") {
		t.Fatalf("hostinger cookie must not ride to evil.example, got %q", h)
	}
	// Header() keeps the old unfiltered behaviour (backward
	// compat for callers that already scoped the request).
	if !strings.Contains(sess.Header(), "audit-b=") {
		t.Fatal("Header() must still render all cookies")
	}
	// HeaderFor (domain only) drops the foreign domain.
	h = sess.HeaderFor("www.hostinger.com")
	if strings.Contains(h, "audit-b=") || !strings.Contains(h, "audit-d=") {
		t.Fatalf("HeaderFor must filter by domain only, got %q", h)
	}
}

// --- G6: live-check fallback routes ---

func TestCookieFixLiveCheckFallbackRoutes(t *testing.T) {
	routes := []ProbeRoute{{Host: "hpanel.hostinger.com", Path: "/"}, {Path: "/api/user/me"}}
	probe := func(url, header string) (int, error) {
		if strings.Contains(url, "/api/user/me") {
			return 404, nil
		}
		if strings.Contains(url, "hpanel") {
			if strings.Contains(header, "good-live") {
				return 200, nil
			}
			return 403, nil // guest and dead sessions alike
		}
		return 200, nil // homepage
	}
	// Live session: hpanel 200, guest 403 -> live, route named.
	live := LiveCheckWithRoutes(probe, "https://www.hostinger.com", Session{Role: "test-a", Target: "hostinger.com", Cookies: []Cookie{{Name: "s", Value: "good-live", Path: "/"}}}, routes)
	if live.State != Live || live.Route != "hpanel.hostinger.com/" {
		t.Fatalf("hpanel differential must prove live: %+v", live)
	}
	// Dead-or-blocked: hpanel 403 authed AND guest is undecidable
	// (WAF shape) — unknown, never expired-by-403 (audit case 21).
	dead := LiveCheckWithRoutes(probe, "https://www.hostinger.com", Session{Role: "test-b", Target: "hostinger.com", Cookies: []Cookie{{Name: "s", Value: "dummy-dead", Path: "/"}}}, routes)
	if dead.State != Unknown {
		t.Fatalf("hpanel 403 both sides must mean unknown: %+v", dead)
	}
	// Nothing decisive anywhere -> unknown, routes recorded.
	probe500 := func(url, header string) (int, error) {
		if strings.Contains(url, "/api/user/me") {
			return 404, nil
		}
		if strings.Contains(url, "hpanel") {
			return 500, nil
		}
		return 200, nil
	}
	unk := LiveCheckWithRoutes(probe500, "https://www.hostinger.com", Session{Role: "test-c", Target: "hostinger.com", Cookies: []Cookie{{Name: "s", Value: "v", Path: "/"}}}, routes)
	if unk.State != Unknown || !strings.Contains(unk.Note, "hpanel") {
		t.Fatalf("inconclusive routes must stay unknown with the routes named: %+v", unk)
	}
	// Default routes for a hostinger base include hpanel first.
	def := DefaultProbeRoutes("https://www.hostinger.com")
	if len(def) < 2 || def[0].Host != "hpanel.hostinger.com" {
		t.Fatalf("hostinger defaults must lead with hpanel: %+v", def)
	}
	// Default routes for any other host are just /api/user/me.
	def = DefaultProbeRoutes("https://example.com")
	if len(def) != 1 || def[0].Path != "/api/user/me" {
		t.Fatalf("generic defaults must be /api/user/me only: %+v", def)
	}
}

// --- Per-site identification: static ranking ---

func rankFixture() Session {
	future := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	return Session{Role: "test-a", Cookies: []Cookie{
		{Name: "csrf-token", Value: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", Domain: "hostinger.com", Path: "/", HTTPOnly: true, Secure: true, SameSite: "lax", SessionCookie: true, FlagsKnown: true},
		{Name: "hpanel-session", Value: "Kx9mQ2vR7tY4wN8sL3pD6fH1jK5mN9qR2tV8xZ4aB7cD", Domain: "hostinger.com", Path: "/", HTTPOnly: true, Secure: true, SameSite: "lax", SessionCookie: true, FlagsKnown: true},
		{Name: "_ga", Value: "GA1.2.1111111111.2222222222", Domain: "hostinger.com", Path: "/", Expires: &future},
		{Name: "_fbp", Value: "fb.1.1234567890.1234567890", Domain: "facebook.com", Path: "/"},
		{Name: "pref-theme", Value: "dark", Domain: "hostinger.com", Path: "/"},
		{Name: "audit-old", Value: "audit-dummy-old", Domain: "hostinger.com", Path: "/", Expires: &past},
		{Name: "hpanel-session", Value: "Kx9mQ2vR7tY4wN8sL3pD6fH1jK5mN9qR2tV8xZ4aB7cD", Domain: "hostinger.com", Path: "/"},
	}}
}

func TestCookieFixRankCookies(t *testing.T) {
	ranked, excluded := RankCookies(rankFixture(), "www.hostinger.com")
	if len(ranked) != 4 {
		t.Fatalf("want 4 testable cookies, got %d ranked + %d excluded: %+v / %+v", len(ranked), len(excluded), ranked, excluded)
	}
	// csrf-token and hpanel-session tie on static score (both
	// Tier A + full flags + session + high entropy); file order
	// breaks the tie, so csrf-token ranks first — the static
	// score is a prior, not a verdict.
	if ranked[0].Name != "csrf-token" || ranked[1].Name != "hpanel-session" {
		t.Fatalf("top-2 must be csrf-token then hpanel-session (tie, file order): %+v", ranked)
	}
	if ranked[0].Score != ranked[1].Score {
		t.Fatalf("top-2 must tie: %d vs %d", ranked[0].Score, ranked[1].Score)
	}
	// Trackers and preferences score at or below zero.
	for _, r := range ranked[2:] {
		if r.Score > 0 {
			t.Fatalf("tracker/preference %s must not score above 0: %+v", r.Name, r)
		}
	}
	// Exclusions are recorded with reasons, never silent.
	want := map[string]bool{"third-party-domain": false, "expired": false, "duplicate": false}
	for _, r := range excluded {
		want[r.Excluded] = true
	}
	for k, seen := range want {
		if !seen {
			t.Fatalf("excluded set must record %q: %+v", k, excluded)
		}
	}
}

// --- Per-site identification: live ablation ---

// ablationRig answers /api/user/me with "authed-body" only when
// the named auth cookie (with its exact dummy value) is present;
// every other request gets "guest-body". Status alone can never
// tell them apart (both 200) — the body comparison must.
func ablationRig(authName, authValue string) BodyProbeFunc {
	return func(url, header string) (int, string, error) {
		if !strings.Contains(url, "/api/user/me") {
			return 404, "not-found", nil
		}
		if header == "" {
			return 200, "guest-body", nil
		}
		for _, p := range strings.Split(header, ";") {
			kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
			if len(kv) == 2 && kv[0] == authName && kv[1] == authValue {
				return 200, "authed-body", nil
			}
		}
		return 200, "guest-body", nil
	}
}

func TestCookieFixIdentifyAblation(t *testing.T) {
	sess := rankFixture()
	// Drop the excluded cookies for the live run (the rig only
	// needs the testable set); keep file order.
	id := IdentifyAuthCookie(ablationRig("hpanel-session", "Kx9mQ2vR7tY4wN8sL3pD6fH1jK5mN9qR2tV8xZ4aB7cD"), "https://www.hostinger.com", sess, "www.hostinger.com", nil)
	if id.Confidence != AuthConfidenceConfirmed || id.AuthCookie != "hpanel-session" {
		t.Fatalf("ablation must confirm hpanel-session: %+v", id)
	}
	if id.Route != "/api/user/me" {
		t.Fatalf("route must be recorded: %+v", id)
	}
	// The #1 static scorer (csrf-token) was tested AND the #2
	// (hpanel-session) was tested — the run never stops at #1.
	seen := map[string]bool{}
	for _, ev := range id.Ablations {
		seen[ev.Name] = true
		if ev.Name == "csrf-token" && ev.Verdict != "not-auth" {
			t.Fatalf("csrf-token must not confirm (remove/solo both fail): %+v", ev)
		}
		if ev.Name == "hpanel-session" && (ev.Verdict != AuthConfidenceConfirmed || !ev.RemoveFlips || !ev.SoloReproduces) {
			t.Fatalf("hpanel-session must confirm on both halves: %+v", ev)
		}
	}
	if !seen["csrf-token"] || !seen["hpanel-session"] {
		t.Fatalf("ablation must test #1 and #2: %+v", id.Ablations)
	}
	if id.RequestsSent < 6 {
		t.Fatalf("ablation must send baseline + guest + 2x2 halves at least, sent %d", id.RequestsSent)
	}
	// Store extension round-trips through ApplyIdentification.
	ApplyIdentification(&sess, id)
	if sess.IdentifiedAuthCookie != "hpanel-session" || sess.AuthConfidence != AuthConfidenceConfirmed || sess.ProfileHost != "www.hostinger.com" {
		t.Fatalf("store extension must record the identification: %+v", sess)
	}
}

func TestCookieFixIdentifyRenamedAuthCookie(t *testing.T) {
	// The auth cookie renamed to a meaningless name: the name
	// list is not load-bearing — ablation must still find it.
	sess := rankFixture()
	for i := range sess.Cookies {
		if sess.Cookies[i].Name == "hpanel-session" {
			sess.Cookies[i].Name = "zxq-991"
		}
	}
	id := IdentifyAuthCookie(ablationRig("zxq-991", "Kx9mQ2vR7tY4wN8sL3pD6fH1jK5mN9qR2tV8xZ4aB7cD"), "https://www.hostinger.com", sess, "www.hostinger.com", nil)
	if id.Confidence != AuthConfidenceConfirmed || id.AuthCookie != "zxq-991" {
		t.Fatalf("renamed auth cookie must still be found by ablation: %+v", id)
	}
}

func TestCookieFixIdentifyRouteNotGated(t *testing.T) {
	// SPA shell: guest gets the same 200 body as the session.
	rig := func(url, header string) (int, string, error) {
		return 200, "same-shell-body", nil
	}
	id := IdentifyAuthCookie(rig, "https://www.hostinger.com", rankFixture(), "www.hostinger.com", nil)
	if id.Confidence != AuthConfidenceUnidentified || !strings.Contains(id.Note, "route-not-gated") {
		t.Fatalf("ungated route must stay unidentified, never guessed: %+v", id)
	}
}

// --- G3: whole-file add ---

func TestCookieFixParseSessionInputWholeFile(t *testing.T) {
	sess, err := ParseSessionInput([]byte(`{"version":1,"sessions":[{"role":"test-a","cookies":[{"name":"audit-s1","value":"audit-dummy-s1"}]}]}`), "test-a")
	if err != nil {
		t.Fatalf("whole-file single session must parse: %v", err)
	}
	if sess.Role != "test-a" || len(sess.Cookies) != 1 {
		t.Fatalf("bad session: %+v", sess)
	}
	if _, err := ParseSessionInput([]byte(`{"version":1,"sessions":[{"role":"test-a","cookies":[{"name":"s","value":"v"}]},{"role":"test-b","cookies":[{"name":"s","value":"w"}]}]}`), "test-a"); err == nil || !strings.Contains(err.Error(), "auth import") {
		t.Fatalf("multi-session file must point at `auth import`, got %v", err)
	}
	if _, err := ParseSessionInput([]byte(`{"version":1,"sessions":[{"role":"test-b","cookies":[{"name":"s","value":"v"}]}]}`), "test-a"); err == nil {
		t.Fatal("whole-file role disagreeing with --role must be rejected")
	}
}

// --- G7: Windows ACL note ---

func TestCookieFixWindowsACLCheck(t *testing.T) {
	if runtime.GOOS != "windows" {
		if got := CheckWindowsSessionACL("nonexistent.json"); got != "" {
			t.Fatalf("ACL check must be a no-op off Windows, got %q", got)
		}
		return
	}
	// On Windows: best-effort only — it must never fail the
	// run. A temp file inherits its directory ACLs; the check
	// returns "" or a warning, never an error.
	dir := t.TempDir()
	p := filepath.Join(dir, "sessions.json")
	if err := os.WriteFile(p, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = CheckWindowsSessionACL(p)
}

// --- Store extension round-trip ---

func TestCookieFixStoreExtensionRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(filepath.Join(dir, "config", "sessions.json"))
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	sess := Session{Role: "test-a",
		IdentifiedAuthCookie: "hpanel-session",
		AuthConfidence:       AuthConfidenceConfirmed,
		ProfileHost:          "www.hostinger.com",
		Cookies:              []Cookie{{Name: "hpanel-session", Value: "audit-dummy-flagged", Domain: "hostinger.com", Path: "/", Expires: &exp, HTTPOnly: true, Secure: true, SameSite: "lax", SessionCookie: false, FlagsKnown: true}},
	}
	if err := st.Add(sess); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].IdentifiedAuthCookie != "hpanel-session" || got[0].AuthConfidence != AuthConfidenceConfirmed || got[0].ProfileHost != "www.hostinger.com" {
		t.Fatalf("identification fields must round-trip: %+v", got)
	}
	c := got[0].Cookies[0]
	if !c.HTTPOnly || !c.Secure || c.SameSite != "lax" || !c.FlagsKnown || c.Expires == nil {
		t.Fatalf("cookie flags must round-trip: %+v", c)
	}
	view := got[0].View()
	if !view.Cookies[0].HTTPOnly || view.Cookies[0].SameSite != "lax" {
		t.Fatalf("masked view must carry flags, never the value: %+v", view.Cookies[0])
	}
	if strings.Contains(string(mustJSON(view)), "audit-dummy-flagged") {
		t.Fatal("masked view leaks the cookie value")
	}
}
