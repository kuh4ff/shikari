// Tests for the wafProbe retry loop (Resilience Phase B).
package pack

import (
	"testing"

	"shikari/core"
	"shikari/core/waf"
)

// fakeSend is a canned send function: it returns the response
// for a variant ID ("" = plain), records every call, and can
// refuse to send (budget exhausted).
type fakeSend struct {
	calls     []string
	responses map[string]*core.Result
	budget    int // -1 = unlimited; >=0 = sends left
}

func (f *fakeSend) send(v waf.Variant) (*core.Result, bool) {
	if f.budget == 0 {
		return nil, false
	}
	if f.budget > 0 {
		f.budget--
	}
	f.calls = append(f.calls, v.ID)
	if r, ok := f.responses[v.ID]; ok {
		return r, true
	}
	return f.responses[""], true
}

func res403() *core.Result { return &core.Result{Status: 403, Body: "Access Denied"} }
func res200() *core.Result { return &core.Result{Status: 200, Body: "ok"} }
func res429() *core.Result { return &core.Result{Status: 429, Body: ""} }
func resChallenge() *core.Result {
	return &core.Result{Status: 403, Body: `<div id="cf-challenge"><input name="__cf_chl_jschl_tk__"></div>`}
}

// TestWAFProbeBypassWorks proves the core Phase B behaviour:
// a plain 403 retries with the next bypass variant, and a
// variant that gets a 200 is returned as the working one.
func TestWAFProbeBypassWorks(t *testing.T) {
	sess := waf.NewSession(waf.SessionConfig{Tool: "sqli-deep", Target: "example.com", RunID: "test"})
	f := &fakeSend{
		budget: -1,
		responses: map[string]*core.Result{
			"":              res403(),
			"double-encode": res200(),
		},
	}
	res, v := wafProbe(sess, "p1", "query", f.send)
	if res == nil || res.Status != 200 {
		t.Fatalf("wafProbe returned status %v, want 200", res)
	}
	if v.ID != "double-encode" {
		t.Errorf("working variant = %q, want double-encode", v.ID)
	}
	if len(f.calls) != 2 || f.calls[0] != "" || f.calls[1] != "double-encode" {
		t.Errorf("send calls = %v, want [plain double-encode]", f.calls)
	}
	if got := sess.Worked(); got != 1 {
		t.Errorf("Worked() = %d, want 1", got)
	}
}

// TestWAFProbeStopsAfterThree proves the bound: a WAF that
// blocks every variant gets exactly 3 bypass attempts, then
// the probe stops (no hammering).
func TestWAFProbeStopsAfterThree(t *testing.T) {
	sess := waf.NewSession(waf.SessionConfig{Tool: "sqli-deep", Target: "example.com", RunID: "test"})
	f := &fakeSend{
		budget: -1,
		responses: map[string]*core.Result{
			"":               res403(),
			"double-encode":  res403(),
			"comment-spaces": res403(),
			"browser-ua":     res403(),
			"post-method":    res403(),
		},
	}
	res, v := wafProbe(sess, "p1", "query", f.send)
	if res == nil || res.Status != 403 {
		t.Fatalf("wafProbe returned status %v, want 403", res)
	}
	if v.ID != "" {
		t.Errorf("working variant = %q, want none (all blocked)", v.ID)
	}
	if len(f.calls) != 4 { // 1 plain + 3 bypass
		t.Errorf("send calls = %d, want 4 (1 plain + 3 bypass)", len(f.calls))
	}
	if got := sess.Attempts(); got != 3 {
		t.Errorf("Attempts() = %d, want 3", got)
	}
}

// TestWAFProbeChallengeStops proves a JS challenge gets 0
// retries: the probe returns at once with no variant.
func TestWAFProbeChallengeStops(t *testing.T) {
	sess := waf.NewSession(waf.SessionConfig{Tool: "xss-deep", Target: "example.com", RunID: "test"})
	f := &fakeSend{
		budget:    -1,
		responses: map[string]*core.Result{"": resChallenge()},
	}
	res, v := wafProbe(sess, "p1", "query", f.send)
	if res == nil || res.Status != 403 {
		t.Fatalf("wafProbe returned status %v, want 403", res)
	}
	if v.ID != "" {
		t.Errorf("working variant = %q, want none (challenge)", v.ID)
	}
	if len(f.calls) != 1 {
		t.Errorf("send calls = %d, want 1 (challenge = 0 retries)", len(f.calls))
	}
	if got := sess.Attempts(); got != 0 {
		t.Errorf("Attempts() = %d, want 0", got)
	}
}

// TestWAFProbeNotBlocked proves a clean first response is
// returned as-is with no bypass (the common case is a no-op).
func TestWAFProbeNotBlocked(t *testing.T) {
	sess := waf.NewSession(waf.SessionConfig{Tool: "sqli-deep", Target: "example.com", RunID: "test"})
	f := &fakeSend{
		budget:    -1,
		responses: map[string]*core.Result{"": res200()},
	}
	res, v := wafProbe(sess, "p1", "query", f.send)
	if res == nil || res.Status != 200 {
		t.Fatalf("wafProbe returned status %v, want 200", res)
	}
	if v.ID != "" {
		t.Errorf("working variant = %q, want none (not blocked)", v.ID)
	}
	if len(f.calls) != 1 {
		t.Errorf("send calls = %d, want 1", len(f.calls))
	}
	if got := sess.Attempts(); got != 0 {
		t.Errorf("Attempts() = %d, want 0", got)
	}
}

// TestWAFProbeNilSession proves a nil session is a plain send
// (the pre-Phase-B behaviour for library callers).
func TestWAFProbeNilSession(t *testing.T) {
	f := &fakeSend{
		budget:    -1,
		responses: map[string]*core.Result{"": res403()},
	}
	res, v := wafProbe(nil, "p1", "query", f.send)
	if res == nil || res.Status != 403 {
		t.Fatalf("wafProbe returned status %v, want 403", res)
	}
	if v.ID != "" {
		t.Errorf("working variant = %q, want none (nil session)", v.ID)
	}
	if len(f.calls) != 1 {
		t.Errorf("send calls = %d, want 1 (no retry without a session)", len(f.calls))
	}
}

// TestWAFProbeBudgetStops proves a budget-exhausted send stops
// the retry loop at once (no bypass attempt is consumed for a
// send that never happened).
func TestWAFProbeBudgetStops(t *testing.T) {
	sess := waf.NewSession(waf.SessionConfig{Tool: "sqli-deep", Target: "example.com", RunID: "test"})
	f := &fakeSend{
		budget: 1, // only the plain send fits
		responses: map[string]*core.Result{
			"":              res403(),
			"double-encode": res200(),
		},
	}
	res, v := wafProbe(sess, "p1", "query", f.send)
	if res == nil || res.Status != 403 {
		t.Fatalf("wafProbe returned status %v, want 403 (budget stopped the retry)", res)
	}
	if v.ID != "" {
		t.Errorf("working variant = %q, want none (budget)", v.ID)
	}
	if len(f.calls) != 1 {
		t.Errorf("send calls = %d, want 1", len(f.calls))
	}
	if got := sess.Attempts(); got != 0 {
		t.Errorf("Attempts() = %d, want 0 (no variant was sent)", got)
	}
}

// TestWAFProbeRateLimitRetriesSame proves a 429 retries the
// SAME delivery (retry-same) with a backoff, not a payload
// change — and a 200 after the retry is the working result.
func TestWAFProbeRateLimitRetriesSame(t *testing.T) {
	sess2 := waf.NewSession(waf.SessionConfig{Tool: "sqli-deep", Target: "example.com", RunID: "test"})
	calls := 0
	send := func(v waf.Variant) (*core.Result, bool) {
		calls++
		if calls == 1 {
			return res429(), true
		}
		if v.ID != "retry-same" {
			t.Errorf("rate-limit retry used variant %q, want retry-same", v.ID)
		}
		return res200(), true
	}
	res, v := wafProbe(sess2, "p1", "query", send)
	if res == nil || res.Status != 200 {
		t.Fatalf("wafProbe returned status %v, want 200", res)
	}
	if v.ID != "retry-same" {
		t.Errorf("working variant = %q, want retry-same", v.ID)
	}
	if calls != 2 {
		t.Errorf("send calls = %d, want 2", calls)
	}
}
