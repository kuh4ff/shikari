// Tests for the WAF detection + bypass session (Resilience
// Phase B, DESIGN.md §3).
//
// Fixture provenance (honest): no response bodies were recorded
// in the stuck-hunt session (events.jsonl carries status only).
// The status distribution below IS the real stuck-hunt
// distribution, counted from the fetched
// sessions/20261129-153033-www.hostinger.com/events.jsonl
// (3301 request_sent events: 429 = 3159 (95.7%), 403 = 109,
// 400 = 17, 200 = 12, no-status = 4). The bodies/headers in
// the fixtures use the DESIGN §3.1 Cloudflare marker strings
// (the standard Cloudflare block/challenge page strings the
// design documents as observed on hostinger.com); the VM
// cannot reach hostinger.com to record a live body (egress
// proxy, HTTP 000). The markers are labelled as DESIGN
// strings in the fixture comments, not as recorded bodies.
package waf

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// cfHeaders returns Cloudflare response headers (CF-Ray +
// server: cloudflare), as a blocked hostinger.com response
// carries them.
func cfHeaders() http.Header {
	h := http.Header{}
	h.Set("CF-Ray", "8a1b2c3d4e5f6789-FRA")
	h.Set("Server", "cloudflare")
	return h
}

// TestWAFDetect covers all single-response classes.
func TestWAFDetect(t *testing.T) {
	// DESIGN §3.1 strings (standard Cloudflare block page).
	cloudflareBlockBody := `<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Attention Required!</h1><p>Please verify you are a human</p></body></html>`
	challengeBody := `<html><body><div id="cf-challenge"><input type="hidden" name="__cf_chl_jschl_tk__" value="abc"><p>Checking your browser before accessing</p></div></body></html>`
	cases := []struct {
		name string
		res  *core.Result
		want Signal
	}{
		{"nil result", nil, SignalNotBlocked},
		{"200 ok", &core.Result{Status: 200, Body: "<html>hello</html>"}, SignalNotBlocked},
		{"404 not found", &core.Result{Status: 404, Body: "not found"}, SignalNotBlocked},
		{"400 bad request", &core.Result{Status: 400, Body: "bad request"}, SignalNotBlocked},
		// The stuck hunt's dominant signal: 429 (3159 of 3301).
		{"429 rate limit", &core.Result{Status: 429, Body: "rate limited", Headers: cfHeaders()}, SignalRateLimit},
		{"429 no headers", &core.Result{Status: 429, Body: ""}, SignalRateLimit},
		{"429 with Retry-After", &core.Result{Status: 429, Body: "", Headers: func() http.Header { h := http.Header{}; h.Set("Retry-After", "30"); return h }()}, SignalRateLimit},
		// The stuck hunt's second signal: 403 (109 of 3301).
		{"403 attention required", &core.Result{Status: 403, Body: cloudflareBlockBody, Headers: cfHeaders()}, SignalWAFBlock},
		{"403 access denied", &core.Result{Status: 403, Body: "Access Denied - request blocked by WAF"}, SignalWAFBlock},
		{"403 request blocked", &core.Result{Status: 403, Body: "Request blocked by the WAF — access denied"}, SignalWAFBlock},
		// A bare 403 with no WAF marker is NOT a waf-block:
		// the app may 403 for auth, which is not a WAF.
		{"403 bare no marker", &core.Result{Status: 403, Body: "Forbidden"}, SignalNotBlocked},
		// Challenge: 403/503 + JS-challenge markers.
		{"403 challenge page", &core.Result{Status: 403, Body: challengeBody, Headers: cfHeaders()}, SignalChallenge},
		{"503 challenge page", &core.Result{Status: 503, Body: challengeBody, Headers: cfHeaders()}, SignalChallenge},
		// A challenge page must not be misread as a
		// bypassable waf-block even though it says
		// "Attention Required".
		{"challenge beats waf-block", &core.Result{Status: 403, Body: cloudflareBlockBody + challengeBody, Headers: cfHeaders()}, SignalChallenge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Detect(tc.res); got != tc.want {
				t.Errorf("Detect() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestStuckHuntStatusDistribution pins the real stuck-hunt
// distribution (counted from the fetched events.jsonl — see
// the package comment) and asserts Detect classifies each
// status the way the session saw it: 429s are rate-limits,
// 403s with a WAF body are waf-blocks, 200s are clean.
func TestStuckHuntStatusDistribution(t *testing.T) {
	// Real counts: 3301 request_sent, 429 = 3159 (95.7%),
	// 403 = 109, 400 = 17, 200 = 12, no-status = 4.
	if got := Detect(&core.Result{Status: 429}); got != SignalRateLimit {
		t.Errorf("429 -> %q, want rate-limit", got)
	}
	if got := Detect(&core.Result{Status: 403, Body: "Attention Required! | Cloudflare"}); got != SignalWAFBlock {
		t.Errorf("403+WAF-body -> %q, want waf-block", got)
	}
	if got := Detect(&core.Result{Status: 200, Body: "<html>ok</html>"}); got != SignalNotBlocked {
		t.Errorf("200 -> %q, want not-blocked", got)
	}
	if got := Detect(&core.Result{Status: 400, Body: "bad request"}); got != SignalNotBlocked {
		t.Errorf("400 -> %q, want not-blocked", got)
	}
}

// TestSessionIPReputation proves the session upgrade: a lone
// 429 is rate-limit, but 20 consecutive 429s with CF-Ray
// headers upgrade to ip-reputation (DESIGN.md §3.1: "sab
// kuch 429, kuch bhi 200 nahi" + CF headers).
func TestSessionIPReputation(t *testing.T) {
	s := NewSession(SessionConfig{Tool: "sqli-deep", Target: "hostinger.com", RunID: "test"})
	res429 := &core.Result{Status: 429, Body: "", Headers: cfHeaders()}
	if got := s.Signal(res429); got != SignalRateLimit {
		t.Fatalf("first 429 -> %q, want rate-limit", got)
	}
	// Feed 19 more 429s (20 total in the window).
	for i := 0; i < 19; i++ {
		s.Signal(res429)
	}
	if got := s.Signal(res429); got != SignalIPReputation {
		t.Errorf("21st consecutive 429 with CF-Ray -> %q, want ip-reputation", got)
	}
	// Without CF headers the upgrade never fires.
	s2 := NewSession(SessionConfig{Tool: "sqli-deep", Target: "hostinger.com", RunID: "test"})
	plain429 := &core.Result{Status: 429, Body: ""}
	for i := 0; i < 25; i++ {
		if got := s2.Signal(plain429); got == SignalIPReputation {
			t.Fatalf("429 without CF headers upgraded to ip-reputation at i=%d", i)
		}
	}
	// A 200 in the window breaks the storm.
	s3 := NewSession(SessionConfig{Tool: "sqli-deep", Target: "hostinger.com", RunID: "test"})
	for i := 0; i < 19; i++ {
		s3.Signal(res429)
	}
	s3.Signal(&core.Result{Status: 200, Body: "ok"})
	if got := s3.Signal(res429); got == SignalIPReputation {
		t.Errorf("429 after a 200 upgraded to ip-reputation, want rate-limit")
	}
}

// TestVariantsForOrder pins the selection order: encoding
// first, then header, then method (kind-aware).
func TestVariantsForOrder(t *testing.T) {
	sqli := VariantsFor(SignalWAFBlock, "sqli-deep", "query")
	wantSQLi := []string{"double-encode", "comment-spaces", "browser-ua", "post-method"}
	if len(sqli) != len(wantSQLi) {
		t.Fatalf("sqli query variants = %d, want %d: %v", len(sqli), len(wantSQLi), sqli)
	}
	for i, w := range wantSQLi {
		if sqli[i].ID != w {
			t.Errorf("sqli variant[%d] = %q, want %q", i, sqli[i].ID, w)
		}
	}
	xss := VariantsFor(SignalWAFBlock, "xss-deep", "post-form")
	wantXSS := []string{"case-mix", "entities", "browser-ua", "get-method"}
	if len(xss) != len(wantXSS) {
		t.Fatalf("xss post-form variants = %d, want %d: %v", len(xss), len(wantXSS), xss)
	}
	for i, w := range wantXSS {
		if xss[i].ID != w {
			t.Errorf("xss variant[%d] = %q, want %q", i, xss[i].ID, w)
		}
	}
	// Header/cookie points get no method variant.
	hdr := VariantsFor(SignalWAFBlock, "sqli-deep", "header")
	for _, v := range hdr {
		if v.Family == FamilyMethod {
			t.Errorf("header point got a method variant: %q", v.ID)
		}
	}
	// A cookie point gets no header variant either: the
	// cookie send API takes no extra headers, so there is
	// no delivery to attach a browser UA to.
	ck := VariantsFor(SignalWAFBlock, "sqli-deep", "cookie")
	for _, v := range ck {
		if v.Family == FamilyHeader {
			t.Errorf("cookie point got a header variant: %q", v.ID)
		}
		if v.Family == FamilyMethod {
			t.Errorf("cookie point got a method variant: %q", v.ID)
		}
	}
	if len(ck) != 2 { // encoding only
		t.Errorf("cookie variants = %d, want 2 (encoding only): %v", len(ck), ck)
	}
	// Non-waf-block signals get no variants.
	for _, sig := range []Signal{SignalNotBlocked, SignalRateLimit, SignalChallenge, SignalIPReputation} {
		if vs := VariantsFor(sig, "sqli-deep", "query"); len(vs) != 0 {
			t.Errorf("VariantsFor(%q) = %d variants, want 0", sig, len(vs))
		}
	}
}

// TestBackoff pins the exponential backoff: 1s, 5s, 30s.
func TestBackoff(t *testing.T) {
	if got := Backoff(0); got != time.Second {
		t.Errorf("Backoff(0) = %v, want 1s", got)
	}
	if got := Backoff(1); got != 5*time.Second {
		t.Errorf("Backoff(1) = %v, want 5s", got)
	}
	if got := Backoff(2); got != 30*time.Second {
		t.Errorf("Backoff(2) = %v, want 30s", got)
	}
	if got := Backoff(9); got != 30*time.Second {
		t.Errorf("Backoff(9) = %v, want 30s (capped)", got)
	}
}

// TestSessionBounds enforces the hard bounds: max 3 per
// point, max 50 per hunt, challenge → 0 retries, and the
// backoff is returned for rate-limit retries.
func TestSessionBounds(t *testing.T) {
	var slept []time.Duration
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", RunID: "test",
		Sleep: func(d time.Duration) { slept = append(slept, d) },
	})
	// Challenge: 0 retries, nothing consumed.
	if _, _, ok := s.Next(SignalChallenge, "p1", "query"); ok {
		t.Error("challenge returned a retry, want 0 retries")
	}
	if got := s.Attempts(); got != 0 {
		t.Errorf("challenge consumed %d attempts, want 0", got)
	}
	// Not-blocked: nothing to do.
	if _, _, ok := s.Next(SignalNotBlocked, "p1", "query"); ok {
		t.Error("not-blocked returned a retry, want none")
	}
	// WAF-block on one point: exactly 3 attempts (the point
	// has 4 variants — double-encode, comment-spaces,
	// browser-ua, post-method — but the per-point bound is 3).
	for i := 0; i < 3; i++ {
		v, d, ok := s.Next(SignalWAFBlock, "p1", "query")
		if !ok {
			t.Fatalf("waf-block attempt %d refused, want allowed", i)
		}
		if d != 0 {
			t.Errorf("waf-block attempt %d backoff = %v, want 0", i, d)
		}
		_ = v
	}
	if _, _, ok := s.Next(SignalWAFBlock, "p1", "query"); ok {
		t.Error("4th waf-block attempt on one point allowed, want refused (max 3/point)")
	}
	if got := s.PointAttempts("p1"); got != 3 {
		t.Errorf("PointAttempts(p1) = %d, want 3", got)
	}
	// A different point still gets its own 3.
	if _, _, ok := s.Next(SignalWAFBlock, "p2", "query"); !ok {
		t.Error("a fresh point was refused, want its own 3 attempts")
	}
	// Rate-limit: retry-same + backoff 1s then 5s then 30s.
	s2 := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", RunID: "test",
		Sleep: func(d time.Duration) { slept = append(slept, d) },
	})
	v, d, ok := s2.Next(SignalRateLimit, "p1", "query")
	if !ok || v.ID != "retry-same" {
		t.Fatalf("rate-limit -> (%q, %v, %v), want (retry-same, 1s, true)", v.ID, d, ok)
	}
	if d != time.Second {
		t.Errorf("rate-limit backoff 1st = %v, want 1s", d)
	}
	v, d, ok = s2.Next(SignalRateLimit, "p1", "query")
	if !ok || d != 5*time.Second {
		t.Errorf("rate-limit 2nd -> (%q, %v, %v), want (retry-same, 5s, true)", v.ID, d, ok)
	}
	v, d, ok = s2.Next(SignalRateLimit, "p1", "query")
	if !ok || d != 30*time.Second {
		t.Errorf("rate-limit 3rd -> (%q, %v, %v), want (retry-same, 30s, true)", v.ID, d, ok)
	}
	if _, _, ok := s2.Next(SignalRateLimit, "p1", "query"); ok {
		t.Error("4th rate-limit retry on one point allowed, want refused (max 3/point)")
	}
	// Per-hunt budget: 50 total. A session with maxPerHunt=2
	// refuses the 3rd attempt even on a fresh point.
	s3 := NewSession(SessionConfig{Tool: "sqli-deep", Target: "hostinger.com", RunID: "test", MaxPerHunt: 2})
	if _, _, ok := s3.Next(SignalWAFBlock, "p1", "query"); !ok {
		t.Fatal("hunt attempt 1 refused")
	}
	if _, _, ok := s3.Next(SignalWAFBlock, "p2", "query"); !ok {
		t.Fatal("hunt attempt 2 refused")
	}
	if _, _, ok := s3.Next(SignalWAFBlock, "p3", "query"); ok {
		t.Error("3rd hunt attempt allowed with MaxPerHunt=2, want refused")
	}
}

// TestSessionDeterministic proves the selector is
// deterministic: the same (target, tool, runID, point,
// signal) always yields the same variant sequence, and the
// seed is stable.
func TestSessionDeterministic(t *testing.T) {
	mk := func() *Session {
		return NewSession(SessionConfig{Tool: "xss-deep", Target: "hostinger.com", RunID: "run-1"})
	}
	a, b := mk(), mk()
	if a.seed != b.seed {
		t.Errorf("seed differs across identical configs: %q vs %q", a.seed, b.seed)
	}
	var seqA, seqB []string
	for i := 0; i < 3; i++ {
		v, _, ok := a.Next(SignalWAFBlock, "p1", "query")
		if !ok {
			t.Fatal("session A refused a bounded attempt")
		}
		seqA = append(seqA, v.ID)
		v, _, ok = b.Next(SignalWAFBlock, "p1", "query")
		if !ok {
			t.Fatal("session B refused a bounded attempt")
		}
		seqB = append(seqB, v.ID)
	}
	for i := range seqA {
		if seqA[i] != seqB[i] {
			t.Errorf("variant[%d] differs: %q vs %q", i, seqA[i], seqB[i])
		}
	}
	if want := []string{"case-mix", "entities", "browser-ua"}; strings.Join(seqA, ",") != strings.Join(want, ",") {
		t.Errorf("variant sequence = %v, want %v", seqA, want)
	}
}

// fakeRecorder records WAF-bypass rows in memory. It
// implements core.WAFHistoryRecorder (RecordWAFBypass).
type fakeRecorder struct {
	rows []wafBypassRow
	err  error
}

type wafBypassRow struct {
	tool     string
	variants []string
	outcome  string
	note     string
}

func (f *fakeRecorder) RecordWAFBypass(tool, targetType string, variants []string, outcome string, attempts int, note string) error {
	if f.err != nil {
		return f.err
	}
	f.rows = append(f.rows, wafBypassRow{tool: tool, variants: variants, outcome: outcome, note: note})
	return nil
}

// TestSessionReportAudit proves every attempt is recorded:
// strategy.json gets the entry (via the Brain v2 audit
// writer) and the store recorder gets the row. A nil
// variant records nothing.
func TestSessionReportAudit(t *testing.T) {
	dir := t.TempDir()
	rec := &fakeRecorder{}
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", TargetType: "saas-app",
		RunID: "run-1", AuditDir: dir, Recorder: rec,
	})
	// A worked bypass (non-blocked response after the variant).
	v := Variant{ID: "double-encode", Family: FamilyEncoding, Name: "double URL-encode"}
	s.Report("p1", v, SignalNotBlocked, 200)
	if got := s.Worked(); got != 1 {
		t.Errorf("Worked() = %d, want 1", got)
	}
	if got := s.Attempts(); got != 1 {
		t.Errorf("Attempts() = %d, want 1", got)
	}
	// strategy.json has one entry with the right outcome.
	data, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("strategy.json not written: %v", err)
	}
	if !strings.Contains(string(data), "double-encode") {
		t.Errorf("strategy.json lacks the variant id: %s", data)
	}
	if !strings.Contains(string(data), `"outcome": "confirmed"`) {
		t.Errorf("strategy.json lacks outcome confirmed: %s", data)
	}
	if !strings.Contains(string(data), `"waf_signal": "not-blocked"`) && !strings.Contains(string(data), "not-blocked") {
		t.Errorf("strategy.json lacks the WAF signal: %s", data)
	}
	// The store got one row, confirmed.
	if len(rec.rows) != 1 {
		t.Fatalf("recorder rows = %d, want 1", len(rec.rows))
	}
	if rec.rows[0].outcome != "confirmed" || rec.rows[0].tool != "sqli-deep" {
		t.Errorf("row = %+v, want confirmed/sqli-deep", rec.rows[0])
	}
	// A still-blocked bypass records "empty".
	s.Report("p1", Variant{ID: "comment-spaces", Family: FamilyEncoding}, SignalWAFBlock, 403)
	if got := s.Blocked(); got != 1 {
		t.Errorf("Blocked() = %d, want 1", got)
	}
	if len(rec.rows) != 2 || rec.rows[1].outcome != "empty" {
		t.Errorf("second row = %+v, want empty", rec.rows)
	}
	// A zero variant records nothing.
	before := len(rec.rows)
	s.Report("p1", Variant{}, SignalWAFBlock, 403)
	if len(rec.rows) != before {
		t.Error("zero variant recorded a row, want nothing")
	}
	if got := s.Attempts(); got != 2 {
		t.Errorf("Attempts() = %d after a zero-variant report, want 2", got)
	}
}

// TestSessionReportChallenge counts challenges.
func TestSessionReportChallenge(t *testing.T) {
	s := NewSession(SessionConfig{Tool: "xss-deep", Target: "hostinger.com", RunID: "run-1"})
	s.Report("p1", Variant{ID: "case-mix", Family: FamilyEncoding}, SignalChallenge, 403)
	if got := s.Challenges(); got != 1 {
		t.Errorf("Challenges() = %d, want 1", got)
	}
}

// TestHasCloudflareHeaders pins the header check.
func TestHasCloudflareHeaders(t *testing.T) {
	if !HasCloudflareHeaders(cfHeaders()) {
		t.Error("CF-Ray + server:cloudflare not detected")
	}
	h := http.Header{}
	h.Set("Server", "nginx")
	if HasCloudflareHeaders(h) {
		t.Error("nginx detected as Cloudflare")
	}
	if HasCloudflareHeaders(nil) {
		t.Error("nil headers detected as Cloudflare")
	}
}
