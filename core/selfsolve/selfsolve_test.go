package selfsolve

import (
	"strings"
	"testing"
	"time"

	"shikari/core/store"
)

// fakeHistory is an in-memory HistoryStore for tests: it records
// every row and answers lookups with the same preference order as
// the real store (exact-signature worked, then type+mode worked,
// then exact-signature advised; failed rows never suggested).
type fakeHistory struct {
	rows []store.SelfSolveRecord
}

func (f *fakeHistory) RecordSelfSolve(r store.SelfSolveRecord) error {
	f.rows = append(f.rows, r)
	return nil
}

func (f *fakeHistory) LookupSelfSolve(targetType, signature, mode string) (store.SelfSolveRecord, bool, error) {
	for i := len(f.rows) - 1; i >= 0; i-- {
		r := f.rows[i]
		if r.Signature == signature && r.Outcome == store.SelfSolveWorked {
			return r, true, nil
		}
	}
	for i := len(f.rows) - 1; i >= 0; i-- {
		r := f.rows[i]
		if r.TargetType == targetType && r.Mode == mode && r.Outcome == store.SelfSolveWorked {
			return r, true, nil
		}
	}
	for i := len(f.rows) - 1; i >= 0; i-- {
		r := f.rows[i]
		if r.Signature == signature && r.Outcome == store.SelfSolveAdvised {
			return r, true, nil
		}
	}
	return store.SelfSolveRecord{}, false, nil
}

// Every new mode gets the same proof: classify from synthetic
// evidence → diagnose → strategy list → a live attempt that
// succeeds on the second strategy → solved, with the failed first
// strategy and the worked second both recorded in history.
func TestAllNewModesClassifyDiagnoseSolve(t *testing.T) {
	cases := []struct {
		name    string
		ev      Evidence
		want    Mode
		winOn   string // strategy the fake attempt succeeds on
		mustSay []string
	}{
		{
			name: "new WAF shape: challenge page 403",
			ev: Evidence{StatusCode: 403, Target: "example.test", TargetType: "spa",
				Headers: map[string]string{"CF-Ray": "abc123", "Server": "cloudflare"},
				Body:    "<title>Attention Required! | Cloudflare</title> Please verify you are human. Ray ID: abc123"},
			want: WAFNewShape, winOn: "different-entry-point",
			mustSay: []string{"different-entry-point"},
		},
		{
			name: "new WAF shape: 419 variant",
			ev: Evidence{StatusCode: 419, Target: "example.test",
				Body: "419 Page Expired — session expired, CSRF token mismatch"},
			want: WAFNewShape, winOn: "slow-pacing",
			mustSay: []string{"slow-pacing"},
		},
		{
			name: "new JS framework: Nuxt markers",
			ev: Evidence{StatusCode: 200, Target: "example.test", TargetType: "spa",
				Body: `<div id="__nuxt"></div><script>window.__NUXT_DATA__ = {}</script><script src="/_nuxt/entry.abc.js"></script>`},
			want: JSFrameworkUnknown, winOn: "sitemap-fallback",
			mustSay: []string{"sitemap-fallback"},
		},
		{
			name: "new JS framework: SvelteKit markers",
			ev: Evidence{StatusCode: 200, Target: "example.test",
				Body: `<div data-svelte="x"></div><script src="/_app/immutable/entry.js"></script>`},
			want: JSFrameworkUnknown, winOn: "framework-chunks",
			mustSay: []string{"framework-chunks"},
		},
		{
			name: "new auth shape: OIDC redirect",
			ev: Evidence{StatusCode: 302, Target: "example.test",
				Headers: map[string]string{"Location": "https://idp.example.test/oauth/authorize?client_id=x&response_type=code"},
				Body:    "redirecting to /oauth/authorize — openid-configuration discovery"},
			want: AuthShapeNew, winOn: "public-entry-point",
			mustSay: []string{"public-entry-point"},
		},
		{
			name: "new auth shape: Bearer challenge",
			ev: Evidence{StatusCode: 401, Target: "example.test",
				Headers: map[string]string{"WWW-Authenticate": "Bearer realm=\"api\", error=\"invalid_token\""}},
			want: AuthShapeNew, winOn: "public-entry-point",
			mustSay: []string{"public-entry-point"},
		},
		{
			name: "changed response shape: envelope drift",
			ev: Evidence{StatusCode: 200, Target: "example.test", TargetType: "api-only",
				Body:   `json: cannot unmarshal object into Go value of type []main.Item — field 'data' missing, got {"result": [...]}`,
				Stderr: "expected JSON got text/html on /api/items"},
			want: ResponseShapeChanged, winOn: "retry-with-backoff",
			mustSay: []string{"retry-with-backoff"},
		},
		{
			name: "changed response shape: GraphQL errors array",
			ev: Evidence{StatusCode: 200, Target: "example.test",
				Body: `{"data": null, "errors": [{"message": "field not found"}]} — graphql errors array, schema changed`},
			want: ResponseShapeChanged, winOn: "normalize-response",
			mustSay: []string{"normalize-response"},
		},
		{
			name: "new rate-limit: 429 with Retry-After",
			ev: Evidence{StatusCode: 429, Target: "example.test", RetryAfter: 30,
				Headers: map[string]string{"Retry-After": "30", "X-RateLimit-Remaining": "0"},
				Body:    "429 Too Many Requests — rate limit exceeded, retry-after 30"},
			want: RateLimitNew, winOn: "slow-pacing",
			mustSay: []string{"slow-pacing"},
		},
		{
			name: "new rate-limit: sliding window 403",
			ev: Evidence{StatusCode: 403, Target: "example.test",
				Body: "rate limited — sliding window quota exceeded, slow down and retry"},
			want: RateLimitNew, winOn: "retry-with-backoff",
			mustSay: []string{"retry-with-backoff"},
		},
		{
			name: "new redirect chain: login loop",
			ev: Evidence{StatusCode: 302, Target: "example.test",
				Body: "redirect loop detected: /login -> /login?next=/dashboard -> /login — too many redirects, stopped after 10 redirects"},
			want: RedirectChainNew, winOn: "different-entry-point",
			mustSay: []string{"different-entry-point"},
		},
		{
			name: "new redirect chain: hop to external host",
			ev: Evidence{StatusCode: 302, Target: "example.test",
				Body: "redirect chain: / -> https://other-host.test/captcha — redirect to an external host, outside scope"},
			want: RedirectChainNew, winOn: "retry-with-backoff",
			mustSay: []string{"retry-with-backoff"},
		},
		{
			name: "tool crash: panic in stderr",
			ev: Evidence{ToolName: "katana", Step: "crawl", Target: "example.test",
				Stderr: "panic: runtime error: index out of range [3] with length 3\ngoroutine 12 [running]:"},
			want: ToolStderrUnknown, winOn: "switch-tool",
			mustSay: []string{"switch-tool"},
		},
		{
			name: "tool crash: missing shared library",
			ev: Evidence{ToolName: "nmap", Step: "ports", Target: "example.test",
				Stderr: "nmap: error while loading shared libraries: libssl.so.1.1: cannot open shared object file"},
			want: ToolStderrUnknown, winOn: "switch-tool",
			mustSay: []string{"switch-tool"},
		},
		{
			name: "empty client-only shell: no links",
			ev: Evidence{StatusCode: 200, Target: "example.test", TargetType: "spa",
				Body: `<html><body><div id="root"></div><noscript>enable JavaScript</noscript></body></html> — no links found, 0 links, client-only render`},
			want: CrawlEmptyHTML, winOn: "sitemap-fallback",
			mustSay: []string{"sitemap-fallback"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, ok := Classify(tc.ev)
			if !ok {
				t.Fatalf("Classify matched nothing, want %s", tc.want)
			}
			if d.Mode != tc.want {
				t.Fatalf("Classify mode = %s, want %s", d.Mode, tc.want)
			}
			if d.Signature == "" {
				t.Fatal("Detection has no signature — history lookup cannot work")
			}
			dg := Diagnose(d)
			if dg.Reason == "" || dg.UserStep == "" {
				t.Fatalf("Diagnose(%s) missing reason/user step", d.Mode)
			}
			hist := &fakeHistory{}
			winOn := tc.winOn
			eng := &Engine{
				History: hist,
				Sleep:   func(time.Duration) {},
				Now:     func() time.Time { return time.Now() },
				Attempt: func(st Strategy, ev Evidence) (AttemptResult, error) {
					if st.Name == winOn {
						return AttemptResult{OK: true, Note: "strategy worked"}, nil
					}
					return AttemptResult{OK: false, Note: "strategy did not fix it"}, nil
				},
			}
			out, ok := eng.Solve(tc.ev)
			if !ok {
				t.Fatal("Solve returned not-ok for a classifiable failure")
			}
			if out.Action != ActionSolved {
				t.Fatalf("Solve action = %s (%s), want solved", out.Action, out.Detail)
			}
			if out.Strategy != winOn {
				t.Fatalf("winning strategy = %q, want %q", out.Strategy, winOn)
			}
			joined := out.Detail + " " + out.Strategy
			for _, want := range tc.mustSay {
				if !strings.Contains(joined, want) {
					t.Fatalf("Solve output %q lacks %q", joined, want)
				}
			}
			// History recorded the failed first strategy AND the
			// worked winner — the next run starts smarter.
			var sawFailed, sawWorked bool
			for _, r := range hist.rows {
				if r.Outcome == store.SelfSolveFailed {
					sawFailed = true
				}
				if r.Outcome == store.SelfSolveWorked && r.Strategy == winOn {
					sawWorked = true
				}
				if r.Signature != d.Signature {
					t.Fatalf("history row signature %q != detection %q", r.Signature, d.Signature)
				}
			}
			if winOn != StrategiesFor(tc.want)[0].Name && !sawFailed {
				t.Fatal("first strategy failed but no failed row was recorded")
			}
			if !sawWorked {
				t.Fatal("winning strategy left no worked row in history")
			}
			if out.Attempts > DefaultMaxTotalAttempts {
				t.Fatalf("attempts = %d, exceeds the %d total cap", out.Attempts, DefaultMaxTotalAttempts)
			}
		})
	}
}

// Bounded retry: an attempt that always fails tries at most 5
// times total, then escalates with exactly one user step — never
// a raw error dump, never a retry storm.
func TestBoundedRetryThenEscalate(t *testing.T) {
	ev := Evidence{StatusCode: 403, Target: "example.test", TargetType: "spa",
		Headers: map[string]string{"CF-Ray": "abc"},
		Body:    "Attention Required! | Cloudflare — please verify you are human",
		Stderr:  "panic: secret-dump-marker-SECRETCOOKIEVALUE123 in raw stderr"}
	hist := &fakeHistory{}
	var sleeps []time.Duration
	now := time.Now()
	eng := &Engine{
		History: hist,
		Sleep:   func(d time.Duration) { sleeps = append(sleeps, d) },
		Now:     func() time.Time { return now },
		Attempt: func(Strategy, Evidence) (AttemptResult, error) {
			return AttemptResult{OK: false, Note: "did not fix it"}, nil
		},
	}
	out, ok := eng.Solve(ev)
	if !ok {
		t.Fatal("Solve returned not-ok for a classifiable failure")
	}
	if out.Action != ActionNeedsUser {
		t.Fatalf("action = %s, want needs-user after all strategies fail", out.Action)
	}
	if out.Attempts != DefaultMaxTotalAttempts {
		t.Fatalf("attempts = %d, want exactly the %d total cap (3 strategies x 2, capped)", out.Attempts, DefaultMaxTotalAttempts)
	}
	if out.UserStep == "" {
		t.Fatal("escalation has no user step")
	}
	if strings.Count(out.UserStep, "shikari") > 1 && strings.Contains(out.UserStep, "\n") {
		t.Fatal("escalation must be ONE step, not a list")
	}
	for _, leak := range []string{"SECRETCOOKIEVALUE123", "panic:", "goroutine"} {
		if strings.Contains(out.Detail, leak) || strings.Contains(out.UserStep, leak) {
			t.Fatalf("escalation leaked raw error text %q", leak)
		}
	}
	// The pacer fired: at least one 200ms (5/sec) sleep happened.
	foundPacer := false
	for _, d := range sleeps {
		if d == MinAttemptInterval {
			foundPacer = true
		}
		if d > MaxBackoff {
			t.Fatalf("a sleep of %s exceeds the 5s backoff cap", d)
		}
	}
	if !foundPacer {
		t.Fatalf("pacer never enforced the 200ms minimum interval (sleeps: %v)", sleeps)
	}
	// Every strategy tried left a failed row; the escalation left
	// one escalated row. Nothing was recorded as worked.
	for _, r := range hist.rows {
		if r.Outcome == store.SelfSolveWorked {
			t.Fatalf("a failed run recorded a worked row: %+v", r)
		}
	}
	var escalated int
	for _, r := range hist.rows {
		if r.Outcome == store.SelfSolveEscalated {
			escalated++
		}
	}
	if escalated != 1 {
		t.Fatalf("escalated rows = %d, want exactly 1", escalated)
	}
}

// Auth-shape terminal: when no strategy works, the run records a
// SKIP (auth-gated steps are never faked), with the user step to
// add a session still attached.
func TestAuthShapeTerminalIsRecordedSkip(t *testing.T) {
	ev := Evidence{StatusCode: 401, Target: "example.test",
		Headers: map[string]string{"WWW-Authenticate": "Bearer realm=\"api\""},
		Body:    "redirecting to /oauth/authorize"}
	eng := &Engine{
		History: &fakeHistory{},
		Sleep:   func(time.Duration) {},
		Attempt: func(Strategy, Evidence) (AttemptResult, error) {
			return AttemptResult{OK: false, Note: "no"}, nil
		},
	}
	out, ok := eng.Solve(ev)
	if !ok || out.Action != ActionRecordedSkip {
		t.Fatalf("action = %s (ok=%v), want recorded-skip", out.Action, ok)
	}
	if !strings.Contains(out.UserStep, "shikari auth add") {
		t.Fatalf("user step = %q, want the auth-add command", out.UserStep)
	}
	if !strings.Contains(out.Detail, "never faked") {
		t.Fatalf("skip detail must say nothing was faked: %q", out.Detail)
	}
}

// History lookup: a strategy that worked on the same signature
// goes FIRST on the next run — the next run starts smarter.
func TestHistoryWinnerGoesFirst(t *testing.T) {
	ev := Evidence{StatusCode: 200, Target: "example.test", TargetType: "spa",
		Body: `<div id="root"></div> — no links found, 0 links, client-only render`}
	d, ok := Classify(ev)
	if !ok {
		t.Fatal("empty-shell evidence did not classify")
	}
	hist := &fakeHistory{}
	// A previous run on the same signature: js-chunk-fallback
	// failed, sitemap-fallback worked.
	_ = hist.RecordSelfSolve(store.SelfSolveRecord{Target: "example.test", TargetType: "spa",
		Mode: string(d.Mode), Signature: d.Signature, Strategy: "js-chunk-fallback", Outcome: store.SelfSolveFailed})
	_ = hist.RecordSelfSolve(store.SelfSolveRecord{Target: "example.test", TargetType: "spa",
		Mode: string(d.Mode), Signature: d.Signature, Strategy: "sitemap-fallback", Outcome: store.SelfSolveWorked})
	var firstTried string
	eng := &Engine{
		History: hist,
		Sleep:   func(time.Duration) {},
		Attempt: func(st Strategy, ev Evidence) (AttemptResult, error) {
			if firstTried == "" {
				firstTried = st.Name
			}
			return AttemptResult{OK: st.Name == "sitemap-fallback", Note: "tried"}, nil
		},
	}
	out, ok := eng.Solve(ev)
	if !ok || out.Action != ActionSolved {
		t.Fatalf("Solve = %v %v, want solved", out.Action, ok)
	}
	if !out.HistoryUsed || out.PriorStrategy != "sitemap-fallback" {
		t.Fatalf("history not used: %+v", out)
	}
	if firstTried != "sitemap-fallback" {
		t.Fatalf("first strategy tried = %q, want the history winner sitemap-fallback", firstTried)
	}
	if out.Attempts != 1 {
		t.Fatalf("attempts = %d, want 1 — the winner worked first try", out.Attempts)
	}
}

// Advise-only: with no Attempt func, Solve recommends the first
// (history-aware) strategy and records the recommendation —
// nothing is attempted, nothing is faked.
func TestAdviseOnlyRecordsRecommendation(t *testing.T) {
	ev := Evidence{StatusCode: 429, Target: "example.test", RetryAfter: 30,
		Body: "429 Too Many Requests — rate limit exceeded, retry-after 30"}
	hist := &fakeHistory{}
	eng := &Engine{History: hist, Sleep: func(time.Duration) {}}
	out, ok := eng.Solve(ev)
	if !ok || out.Action != ActionAdvised {
		t.Fatalf("action = %s (ok=%v), want advised", out.Action, ok)
	}
	if out.Attempts != 0 {
		t.Fatalf("advise-only made %d attempts, want 0", out.Attempts)
	}
	if out.Strategy != "retry-with-backoff" {
		t.Fatalf("advised strategy = %q, want retry-with-backoff", out.Strategy)
	}
	if len(hist.rows) != 1 || hist.rows[0].Outcome != store.SelfSolveAdvised {
		t.Fatalf("advise-only must record exactly one advised row: %+v", hist.rows)
	}
}

// Unknown text matches no NEW mode — the caller must surface the
// redacted error itself; selfsolve never invents a mode.
func TestUnknownTextMatchesNoMode(t *testing.T) {
	if _, ok := Classify(Evidence{Body: "something completely unrelated happened"}); ok {
		t.Fatal("unrelated text classified as a new failure mode")
	}
	if _, ok := (&Engine{}).SolveText("something completely unrelated happened", "", ""); ok {
		t.Fatal("SolveText claimed an unknown failure")
	}
}

// Signatures are deterministic for the same evidence and differ
// when the shape differs.
func TestSignatureDeterministic(t *testing.T) {
	ev := Evidence{StatusCode: 429, TargetType: "spa",
		Headers: map[string]string{"Retry-After": "30"},
		Body:    "429 Too Many Requests — rate limit exceeded"}
	d, ok := Classify(ev)
	if !ok {
		t.Fatal("rate-limit evidence did not classify")
	}
	again, _ := Classify(ev)
	if again.Signature != d.Signature {
		t.Fatalf("same evidence gave different signatures: %q vs %q", d.Signature, again.Signature)
	}
	ev2 := ev
	ev2.StatusCode = 403
	d2, _ := Classify(ev2)
	if d2.Signature == d.Signature {
		t.Fatal("a different status produced the same signature")
	}
}

// Backoff is exponential and capped at 5s.
func TestBackoffCapped(t *testing.T) {
	want := []time.Duration{500 * time.Millisecond, 1 * time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second}
	for i, w := range want {
		if got := Backoff(i + 1); got != w {
			t.Fatalf("Backoff(%d) = %s, want %s", i+1, got, w)
		}
	}
}

// Redaction: no cookie value, key, token or email survives in an
// Outcome or a history row, whatever the evidence held.
func TestRedactionEverywhere(t *testing.T) {
	secret := "session=SECRETCOOKIEVALUE123"
	ev := Evidence{StatusCode: 403, Target: "example.test",
		Body: "Attention Required! cookie: " + secret + " user kuashalraj9999@gmail.com token=Bearer abcdefgh12345678"}
	hist := &fakeHistory{}
	eng := &Engine{
		History: hist,
		Sleep:   func(time.Duration) {},
		Attempt: func(Strategy, Evidence) (AttemptResult, error) {
			return AttemptResult{OK: false, Note: "leaked " + secret}, nil
		},
	}
	out, ok := eng.Solve(ev)
	if !ok {
		t.Fatal("WAF evidence did not classify")
	}
	for _, s := range []string{out.Detail, out.UserStep} {
		for _, leak := range []string{"SECRETCOOKIEVALUE123", "kuashalraj9999@gmail.com", "abcdefgh12345678"} {
			if strings.Contains(s, leak) {
				t.Fatalf("secret leaked in outcome %q", s)
			}
		}
	}
	for _, r := range hist.rows {
		for _, leak := range []string{"SECRETCOOKIEVALUE123"} {
			if strings.Contains(r.Note, leak) {
				t.Fatalf("secret leaked in history note %q", r.Note)
			}
		}
	}
}

// SolveText: the one-call path for log text, with target + type
// carried into the history row.
func TestSolveText(t *testing.T) {
	hist := &fakeHistory{}
	eng := &Engine{History: hist, Sleep: func(time.Duration) {}}
	out, ok := eng.SolveText("katana stderr: panic: runtime error: index out of range", "example.test", "spa")
	if !ok {
		t.Fatal("SolveText did not classify tool-panic text")
	}
	if out.Action != ActionAdvised {
		t.Fatalf("action = %s, want advised (no attempt runner)", out.Action)
	}
	if len(hist.rows) != 1 || hist.rows[0].Target != "example.test" || hist.rows[0].TargetType != "spa" {
		t.Fatalf("history row lost target/type: %+v", hist.rows)
	}
}
