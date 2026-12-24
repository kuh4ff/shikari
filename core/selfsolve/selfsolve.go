// Package selfsolve is SHIKARI's self-solving engine (plan/69).
//
// selfheal (core/selfheal) covers the 14 KNOWN failure modes: each
// has a fixed detector and a fixed auto-fix. selfsolve covers NEW
// problems — failures no detector has seen before:
//
//   - a WAF block with an unfamiliar signature (challenge page,
//     406/419, a vendor header never seen in this repo)
//   - a JS framework the chunk extractor does not recognise
//     (Nuxt, Svelte, Astro, Remix, Qwik, Solid)
//   - an unfamiliar auth shape (OAuth/OIDC/SAML redirect, a Bearer
//     challenge, a magic-link flow)
//   - a response shape that changed since the baseline (JSON
//     envelope drift, GraphQL errors array, HTML where JSON was
//     expected)
//   - a new rate-limit behaviour (429 with Retry-After, a sliding
//     window, a per-session quota)
//   - an unexpected redirect chain (login loop, locale hops, a hop
//     to an external host — out of scope)
//   - a tool that crashed with unfamiliar stderr (panic, segfault,
//     missing shared library, version mismatch)
//   - a homepage that returns 200 with an empty client-only shell
//     (no links, no forms, nothing to crawl)
//
// The loop is always the same — diagnose → strategy → retry →
// record:
//
//  1. Classify: the unknown failure is classified from EVIDENCE
//     (status code, header names/values, body patterns, tool
//     stderr), never from a guess. Unclassifiable input matches
//     nothing; the caller surfaces the redacted error itself.
//  2. History lookup: the run-history store (core/store,
//     selfsolve_history) is asked for the same target-type +
//     failure signature. A strategy that worked before goes FIRST.
//  3. Strategy: an ordered list of alternative strategies per
//     mode — a different tool, a different encoding, a different
//     crawl fallback, slower pacing, a different entry point —
//     never the same failing call again.
//  4. Bounded retry: at most 2 attempts per strategy, at most 5
//     attempts total, exponential backoff (500ms → 5s cap), and a
//     pacer that never lets attempts run faster than 5/sec (the
//     scope rate limit). A retry storm is impossible by
//     construction: the caps are enforced in Solve, not by the
//     caller.
//  5. Record: every attempt and its outcome is written to the
//     run-history store (problem + fix tried, per run), so the
//     NEXT run on a similar target starts smarter.
//  6. Escalate: only when NO strategy works does the engine
//     escalate to the user — with exactly ONE exact step, never a
//     raw error dump, never a stack trace, never a secret.
//
// Rules this package never breaks (see plan/00):
//   - Scope guard absolute: a redirect to an external host is
//     OUT of scope — the engine stops and escalates, it never
//     follows it. Strategies never probe a host outside the run's
//     target list.
//   - Safe-only, approval-gated payloads: strategies change HOW
//     the tool crawls/fetches/parses, never WHAT it sends. No
//     strategy sends a payload, runs an exploit, or chains a
//     finding into a next step.
//   - No destructive work, no SSRF-to-internal, no
//     auto-exploitation, no chaining.
//   - No live model calls, no AI-gateway calls, no User-Agent
//     spoofing: the engine never retries or spoofs the gateway
//     (that failure belongs to selfheal's ai-gateway-blocked mode).
//   - No secret is ever logged or stored: every user-facing and
//     stored string passes through Redact (selfheal.Redact).
//   - Nothing in this package edits main.go, auto.go, tools/,
//     bin/, modules/, core/payloads/, core/ai/ or core/targettype/.
//     It is a library the CLI / DAG lifecycle points call.
package selfsolve

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"shikari/core/selfheal"
	"shikari/core/store"
)

// Mode is one NEW failure mode (beyond selfheal's 14).
type Mode string

const (
	// WAFNewShape: a WAF block with an unfamiliar signature —
	// challenge page, 406/419, a vendor header never seen here.
	WAFNewShape Mode = "waf-new-shape"
	// JSFrameworkUnknown: the page is built on a JS framework the
	// chunk extractor does not recognise (Nuxt/Svelte/Astro/
	// Remix/Qwik/Solid) — route extraction has no parser for it.
	JSFrameworkUnknown Mode = "js-framework-unknown"
	// AuthShapeNew: an unfamiliar auth shape — OAuth/OIDC/SAML
	// redirect, Bearer challenge, PKCE, magic-link flow.
	AuthShapeNew Mode = "auth-shape-new"
	// ResponseShapeChanged: the response shape changed since the
	// baseline — JSON envelope drift, GraphQL errors array, HTML
	// where JSON was expected.
	ResponseShapeChanged Mode = "response-shape-changed"
	// RateLimitNew: a new rate-limit behaviour — 429 with
	// Retry-After, a sliding window, a per-session quota.
	RateLimitNew Mode = "rate-limit-new"
	// RedirectChainNew: an unexpected redirect chain — login loop,
	// locale hops, a hop to an external host (out of scope).
	RedirectChainNew Mode = "redirect-chain-new"
	// ToolStderrUnknown: a tool crashed with unfamiliar stderr —
	// panic, segfault, missing shared library, version mismatch.
	ToolStderrUnknown Mode = "tool-stderr-unknown"
	// CrawlEmptyHTML: the homepage returns 200 with an empty
	// client-only shell — no links, no forms, nothing to crawl.
	CrawlEmptyHTML Mode = "crawl-empty-html"
)

// AllModes lists every new failure mode, in stable order.
var AllModes = []Mode{
	WAFNewShape, JSFrameworkUnknown, AuthShapeNew, ResponseShapeChanged,
	RateLimitNew, RedirectChainNew, ToolStderrUnknown, CrawlEmptyHTML,
}

// Action is what Solve did with a failure.
type Action string

const (
	// ActionSolved: a strategy fixed the failure; the run continues.
	ActionSolved Action = "solved"
	// ActionAdvised: no live attempt runner was supplied, so the
	// engine recommended the first strategy (history-aware) and
	// recorded the recommendation. The caller applies it.
	ActionAdvised Action = "advised"
	// ActionRecordedSkip: the failure means "skip this step with a
	// recorded reason" (auth-gated surface with no session) — the
	// run continues without faking a result.
	ActionRecordedSkip Action = "recorded-skip"
	// ActionNeedsUser: no strategy worked. Outcome.UserStep is the
	// single exact step the user must take.
	ActionNeedsUser Action = "needs-user"
)

// Retry policy — the bounds that make a retry storm impossible.
// Total attempts across ALL strategies in one Solve call never
// exceed MaxTotalAttempts; per-strategy attempts never exceed
// MaxPerStrategy. Backoff is exponential, capped at 5s; the pacer
// never lets attempts run faster than 5/sec (scope rate limit).
const (
	DefaultMaxTotalAttempts = 5
	DefaultMaxPerStrategy   = 2
	MinAttemptInterval      = 200 * time.Millisecond // 5/sec
	MaxBackoff              = 5 * time.Second
)

// Evidence is everything the classifier may read. It is the
// redacted shape of a failure: status code, header NAMES and
// (short) values, body patterns, tool stderr, tool/step names.
// It never holds a cookie value, a key, or a token — callers pass
// redacted text, and Classify redacts again before keeping any of
// it.
type Evidence struct {
	StatusCode int
	Headers    map[string]string // header name -> value (short, redacted)
	Body       string            // response body (snippet; redacted by Classify)
	Stderr     string            // tool stderr (redacted by Classify)
	ToolName   string            // e.g. "katana", "httpx"
	Step       string            // DAG step id, e.g. "crawl"
	Target     string            // host the run was on
	TargetType string            // e.g. "spa", "nextjs", "api-only" ("" when unknown)
	URL        string
	// RetryAfter is the parsed Retry-After value in seconds, when
	// the response carried one (RateLimitNew). 0 means absent.
	RetryAfter int
}

// Detection is one classified NEW failure: the mode plus the
// redacted evidence that matched.
type Detection struct {
	Mode      Mode   `json:"mode"`
	Evidence  string `json:"evidence"`  // redacted, truncated to 200 chars
	Matched   string `json:"matched"`   // the pattern text that matched, redacted
	Signature string `json:"signature"` // normalised failure signature for history lookup
}

// Diagnosis is the human explanation of a Detection.
type Diagnosis struct {
	Mode     Mode   `json:"mode"`
	Reason   string `json:"reason"`    // one line: why it failed
	Tried    string `json:"tried"`     // what was already tried
	UserStep string `json:"user_step"` // the ONE exact step when no strategy works
}

// StrategyKind names the family of an alternative strategy.
type StrategyKind string

const (
	KindSwitchTool          StrategyKind = "switch-tool"           // a different binary for the same step
	KindChangeEncoding      StrategyKind = "change-encoding"       // different URL/body encoding
	KindCrawlFallback       StrategyKind = "crawl-fallback"        // different crawl source (chunks, sitemap, robots)
	KindSlowPacing          StrategyKind = "slow-pacing"           // slower requests, honour Retry-After
	KindDifferentEntryPoint StrategyKind = "different-entry-point" // a different starting URL for the same target
	KindRetryWithBackoff    StrategyKind = "retry-with-backoff"    // re-fetch once, bounded, backed off
	KindNormalizeResponse   StrategyKind = "normalize-response"    // re-parse with a tolerant shape
)

// Strategy is one alternative way past a failure.
type Strategy struct {
	Name   string       `json:"name"` // stable id, e.g. "slow-pacing"
	Kind   StrategyKind `json:"kind"`
	Detail string       `json:"detail"` // what the strategy does, in one line
}

// AttemptResult is what one live attempt of a strategy returned.
type AttemptResult struct {
	OK   bool   // the strategy fixed the failure
	Note string // redacted one-line outcome note
}

// AttemptFunc runs one live attempt of a strategy against the
// evidence's target. It must be safe (--safe, scope-checked,
// rate-limited by the engine's pacer) and must never invent a
// result: OK=false with a note means "tried, did not fix it".
// Nil means "advise-only": Solve recommends a strategy instead of
// running it.
type AttemptFunc func(strategy Strategy, ev Evidence) (AttemptResult, error)

// HistoryStore is the run-history the engine reads and writes.
// *store.Store implements it (RecordSelfSolve / LookupSelfSolve).
type HistoryStore interface {
	RecordSelfSolve(store.SelfSolveRecord) error
	LookupSelfSolve(targetType, signature, mode string) (store.SelfSolveRecord, bool, error)
}

// Outcome is the result of Solve / Advise.
type Outcome struct {
	Mode            Mode     `json:"mode"`
	Action          Action   `json:"action"`
	Strategy        string   `json:"strategy,omitempty"` // the strategy that worked / was advised
	Detail          string   `json:"detail"`             // redacted one-line result
	UserStep        string   `json:"user_step,omitempty"`
	Attempts        int      `json:"attempts"` // total live attempts made (0 in advise-only)
	StrategiesTried []string `json:"strategies_tried,omitempty"`
	HistoryUsed     bool     `json:"history_used"` // a prior run's winning strategy went first
	PriorStrategy   string   `json:"prior_strategy,omitempty"`
}

// Engine is the self-solving engine. Zero value is usable:
// History nil means "no history" (lookup skipped, nothing
// recorded), Attempt nil means advise-only, Sleep nil means
// time.Sleep, Now nil means time.Now.
type Engine struct {
	History          HistoryStore
	Attempt          AttemptFunc
	Sleep            func(time.Duration)
	Now              func() time.Time
	MaxTotalAttempts int
	MaxPerStrategy   int
	lastAttempt      time.Time
}

// --- Classification ---

type detector struct {
	mode    Mode
	pattern *regexp.Regexp
}

var detectors = []detector{
	// Order is precedence, not alphabetical: a redirect chain
	// that happens to mention /login or a captcha must classify
	// as the chain (the chain is the failure; the login/captcha
	// is one hop in it), so RedirectChainNew runs first.
	{RedirectChainNew, regexp.MustCompile(`(?i)(too many redirects|redirect loop|redirect chain|redirect.*(external|off-site|outside scope)|3\+? redirects|redirect.*login.*loop|stopped after \d+ redirects|redirect to captcha)`)},
	{WAFNewShape, regexp.MustCompile(`(?i)(attention required|verify you are human|are you a robot|request blocked|access denied|ray id|cf-ray|cf-challenge|challenge.*cloudflare|cloudflare.*challenge|sucuri|akamai|incapsula|imperva|bot detection|captcha|please verify|unusual traffic|forbidden.*bot|406 not acceptable|419.*(expired|csrf)|x-sucuri|server:\s*cloudflare.*403|403.*cloudflare)`)},
	{JSFrameworkUnknown, regexp.MustCompile(`(?i)(__NUXT__|__NUXT_DATA__|data-svelte|svelte\.|__ASTRO|astro\.|qwik|solid-js|data-solid|__remixContext|remix\.|__vite|vite.*manifest|\.vite/|nuxt\.|_nuxt/|sveltekit|@sveltejs)`)},
	{AuthShapeNew, regexp.MustCompile(`(?i)(www-authenticate:\s*(bearer|basic)|/oauth/authorize|/oauth2/authorize|openid-configuration|/\.well-known/openid|saml|/saml/|login\?next=|signin-oidc|authorization_code|pkce|magic link|/auth/callback|oauth.*redirect|idp.*login)`)},
	{ResponseShapeChanged, regexp.MustCompile(`(?i)(json: cannot unmarshal|unexpected token|expected JSON (got|but)|content-type changed|schema (changed|drift|mismatch)|field 'data' (missing|not found)|"errors":\s*\[|graphql.*errors|envelope.*(changed|drift)|"result":.*instead of.*"data"|expected application/json|got text/html)`)},
	{RateLimitNew, regexp.MustCompile(`(?i)(429|too many requests|rate ?limit(ed|ing)?|retry-after|slow down|quota exceeded|sliding window|x-ratelimit-remaining:\s*0|rate limit.*per (minute|second|hour)|requests per minute exceeded)`)},
	{ToolStderrUnknown, regexp.MustCompile(`(?i)(panic:|segmentation fault|SIGSEGV|fatal error|shared library.*(not found|cannot open)|libssl\.so|version mismatch|incompatible version|traceback \(most recent call\)|module not found|exit status [12]\b|command failed.*exit|undefined symbol|GLIBC.*not found)`)},
	{CrawlEmptyHTML, regexp.MustCompile(`(?i)(no links found|0 links|empty body|<body>\s*</body>|<div id="root">\s*</div>|<div id="app">\s*</div>|client-only render|noscript.*only content|no <a |no forms? found|homepage.*no (links|anchors)|root div empty)`)},
}

// flatten renders Evidence as one classifiable string.
func flatten(ev Evidence) string {
	var b strings.Builder
	fmt.Fprintf(&b, "status %d tool %s step %s url %s target %s target-type %s",
		ev.StatusCode, ev.ToolName, ev.Step, ev.URL, ev.Target, ev.TargetType)
	if len(ev.Headers) > 0 {
		names := make([]string, 0, len(ev.Headers))
		for k := range ev.Headers {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Fprintf(&b, " header %s: %s", k, ev.Headers[k])
		}
	}
	if ev.RetryAfter > 0 {
		fmt.Fprintf(&b, " retry-after %d", ev.RetryAfter)
	}
	if ev.Body != "" {
		fmt.Fprintf(&b, " body %s", ev.Body)
	}
	if ev.Stderr != "" {
		fmt.Fprintf(&b, " stderr %s", ev.Stderr)
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Signature builds the normalised failure signature used for
// history lookup: mode | target-type | status | sorted header
// names | first matched marker. Two runs on the same kind of
// target hitting the same shape share a signature; different
// shapes do not.
func Signature(ev Evidence, mode Mode, matched string) string {
	names := make([]string, 0, len(ev.Headers))
	for k := range ev.Headers {
		names = append(names, strings.ToLower(k))
	}
	sort.Strings(names)
	marker := strings.ToLower(strings.TrimSpace(matched))
	if len(marker) > 60 {
		marker = marker[:60]
	}
	return fmt.Sprintf("%s|%s|%d|%s|%s",
		mode, strings.ToLower(strings.TrimSpace(ev.TargetType)),
		ev.StatusCode, strings.Join(names, ","), marker)
}

// Classify recognises a NEW failure mode in the evidence. ok is
// false when nothing matches — the caller must surface the
// redacted error itself, never invent a mode.
func Classify(ev Evidence) (Detection, bool) {
	red := selfheal.Redact(flatten(ev))
	for _, d := range detectors {
		if m := d.pattern.FindString(red); m != "" {
			det := Detection{
				Mode:     d.mode,
				Evidence: truncate(red, 200),
				Matched:  truncate(m, 120),
			}
			det.Signature = Signature(ev, d.mode, m)
			return det, true
		}
	}
	return Detection{}, false
}

// ClassifyText classifies plain log/error text (no structured
// evidence). Target-type and status are unknown, so the signature
// is weaker — history lookup falls back to mode-only matching.
func ClassifyText(text string) (Detection, bool) {
	ev := Evidence{Body: text, Stderr: text}
	return Classify(ev)
}

// --- Diagnosis ---

var diagnoses = map[Mode]Diagnosis{
	WAFNewShape: {
		Mode:     WAFNewShape,
		Reason:   "the target answered with a WAF block in a shape no known detector recognises (challenge page, 406/419, or an unfamiliar vendor header)",
		Tried:    "the normal fetch — it came back blocked, not as site content",
		UserStep: "check the target's WAF/challenge page in a browser, confirm the block is a bot challenge (not an out-of-scope host), then re-run with the challenge cleared",
	},
	JSFrameworkUnknown: {
		Mode:     JSFrameworkUnknown,
		Reason:   "the page is built on a JS framework the chunk extractor has no parser for, so route extraction found nothing to parse",
		Tried:    "the known-framework chunk parsers (Next.js / plain script-src) — no route literals matched",
		UserStep: "name the framework from the page source (view-source and search for __NUXT__ / data-svelte / __ASTRO__ / __remixContext) and file it so a parser can be added",
	},
	AuthShapeNew: {
		Mode:     AuthShapeNew,
		Reason:   "the target answers with an unfamiliar auth shape (OAuth/OIDC/SAML redirect, Bearer challenge, or magic-link flow) instead of a login form the session flow knows",
		Tried:    "the stored-session live check — it was redirected to an auth provider, not to site content",
		UserStep: "complete the provider login in a browser and add the resulting session with `shikari auth add --role usera --paste`, then re-run",
	},
	ResponseShapeChanged: {
		Mode:     ResponseShapeChanged,
		Reason:   "the response shape changed since the baseline — the JSON envelope drifted, a GraphQL errors array appeared, or HTML arrived where JSON was expected",
		Tried:    "parsing the response with the baseline shape — it failed, so the comparison could not run",
		UserStep: "fetch the endpoint once in a browser, note the new envelope (field names at the top level), and re-run so the parser can be updated",
	},
	RateLimitNew: {
		Mode:     RateLimitNew,
		Reason:   "the target rate-limits in a way no known detector recognises (429 with Retry-After, a sliding window, or a per-session quota)",
		Tried:    "the normal 5/sec pacing — the target answered 429 / rate-limited anyway",
		UserStep: "wait out the limit window (honour the Retry-After value if one was returned), then re-run — do not raise the request rate",
	},
	RedirectChainNew: {
		Mode:     RedirectChainNew,
		Reason:   "the target answers with an unexpected redirect chain (login loop, locale hops, or a hop to an external host)",
		Tried:    "following the redirects — the chain did not land on in-scope site content",
		UserStep: "open the starting URL in a browser, note where the chain ends, and confirm the final host is in scope before re-running",
	},
	ToolStderrUnknown: {
		Mode:     ToolStderrUnknown,
		Reason:   "a recon tool crashed with stderr no known detector recognises (panic, segfault, missing shared library, or version mismatch)",
		Tried:    "running the tool once — it exited without producing output",
		UserStep: "run the named tool once by hand (`shikari tools status` shows the resolved path) and report its exact error line",
	},
	CrawlEmptyHTML: {
		Mode:     CrawlEmptyHTML,
		Reason:   "the homepage returns 200 with an empty client-only shell — no links, no forms, nothing for a crawler to follow",
		Tried:    "the normal crawl (katana + link extraction) — the shell has no anchors to follow",
		UserStep: "check the target is up and in scope in a browser, then re-run discover --deep so the JS-chunk fallback can extract routes from chunks",
	},
}

// Diagnose returns the human explanation for a Detection.
func Diagnose(d Detection) Diagnosis {
	dg, ok := diagnoses[d.Mode]
	if !ok {
		return Diagnosis{Mode: d.Mode, Reason: "unknown failure — no diagnosis recorded", Tried: "nothing matched a known failure mode", UserStep: "report the redacted error text and the command that produced it"}
	}
	return dg
}

// --- Strategies ---

// StrategiesFor returns the ordered alternative strategies for a
// mode: different tool, different encoding, different crawl
// fallback, slower pacing, different entry point — never the same
// failing call again. The list is advisory data: Solve tries them
// in order (history permitting) with bounded attempts each.
func StrategiesFor(mode Mode) []Strategy {
	switch mode {
	case WAFNewShape:
		return []Strategy{
			{Name: "slow-pacing", Kind: KindSlowPacing, Detail: "slow to 1 request per 2 seconds and re-fetch once — a challenge page that is really a rate shape clears; a real block does not"},
			{Name: "different-entry-point", Kind: KindDifferentEntryPoint, Detail: "enter via robots.txt / sitemap.xml on the same host instead of the blocked homepage path"},
			{Name: "change-encoding", Kind: KindChangeEncoding, Detail: "re-encode the path (percent-encoding, trailing-slash variant) and re-fetch once — a path-shaped WAF rule may not match the variant"},
		}
	case JSFrameworkUnknown:
		return []Strategy{
			{Name: "framework-chunks", Kind: KindCrawlFallback, Detail: "extract route literals from the framework's own chunk/manifest files (Nuxt payload, SvelteKit manifest, Astro build output) instead of the known-framework parsers"},
			{Name: "sitemap-fallback", Kind: KindCrawlFallback, Detail: "fall back to sitemap.xml + robots.txt on the same host and verify each listed URL live"},
		}
	case AuthShapeNew:
		return []Strategy{
			{Name: "public-entry-point", Kind: KindDifferentEntryPoint, Detail: "enter via a public page on the same host (homepage, /about) and measure only the unauthenticated surface — never follow the auth-provider redirect off-target"},
		}
	case ResponseShapeChanged:
		return []Strategy{
			{Name: "normalize-response", Kind: KindNormalizeResponse, Detail: "re-parse with a tolerant envelope: accept data/result/items at the top level and a GraphQL errors array as a skip, not a hit"},
			{Name: "retry-with-backoff", Kind: KindRetryWithBackoff, Detail: "re-fetch once after backoff — a shape change that is really a deploy flap returns to the baseline shape"},
		}
	case RateLimitNew:
		return []Strategy{
			{Name: "retry-with-backoff", Kind: KindRetryWithBackoff, Detail: "honour Retry-After when present (otherwise exponential backoff 500ms → 5s) and re-fetch once"},
			{Name: "slow-pacing", Kind: KindSlowPacing, Detail: "drop to 1 request per second for the rest of the run and continue — the quota is per-rate, not per-target"},
		}
	case RedirectChainNew:
		return []Strategy{
			{Name: "different-entry-point", Kind: KindDifferentEntryPoint, Detail: "enter at the chain's final in-scope URL directly (strip the locale prefix / login hop) instead of following the chain"},
			{Name: "retry-with-backoff", Kind: KindRetryWithBackoff, Detail: "follow at most 3 hops once, after backoff — a chain that is really a deploy flap lands on site content"},
		}
	case ToolStderrUnknown:
		return []Strategy{
			{Name: "switch-tool", Kind: KindSwitchTool, Detail: "run the alternate binary for the same step (katana→gau, subfinder→amass, httpx→builtin-probe) — a crash in one tool is not a crash in the step"},
			{Name: "retry-with-backoff", Kind: KindRetryWithBackoff, Detail: "re-run the same tool once after backoff — a transient crash (OOM, temp failure) clears; a real crash fails identically and escalates"},
		}
	case CrawlEmptyHTML:
		return []Strategy{
			{Name: "js-chunk-fallback", Kind: KindCrawlFallback, Detail: "extract route literals from JS chunks (deep-JS) and verify them live, then crawl deep pages — the shell's chunks hold the routes the shell does not link"},
			{Name: "sitemap-fallback", Kind: KindCrawlFallback, Detail: "fall back to sitemap.xml + robots.txt on the same host and verify each listed URL live"},
		}
	}
	return nil
}

// terminalAction is what Solve returns when every strategy failed:
// most modes escalate to the user; AuthShapeNew is a recorded skip
// (auth-gated steps are skipped, never faked — the user step to add
// a session is still attached).
func terminalAction(mode Mode) Action {
	if mode == AuthShapeNew {
		return ActionRecordedSkip
	}
	return ActionNeedsUser
}

// --- Engine ---

func (e *Engine) sleep() func(time.Duration) {
	if e.Sleep != nil {
		return e.Sleep
	}
	return time.Sleep
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) maxTotal() int {
	if e.MaxTotalAttempts > 0 {
		return e.MaxTotalAttempts
	}
	return DefaultMaxTotalAttempts
}

func (e *Engine) maxPer() int {
	if e.MaxPerStrategy > 0 {
		return e.MaxPerStrategy
	}
	return DefaultMaxPerStrategy
}

// Backoff returns the wait before retry attempt n (1-based):
// 500ms, 1s, 2s, 4s, capped at 5s.
func Backoff(retry int) time.Duration {
	d := 500 * time.Millisecond
	for i := 1; i < retry; i++ {
		d *= 2
	}
	if d > MaxBackoff {
		d = MaxBackoff
	}
	return d
}

// waitPacer enforces the 5/sec scope rate limit between live
// attempts: no two attempts start less than 200ms apart.
func (e *Engine) waitPacer() {
	now := e.now()
	if !e.lastAttempt.IsZero() {
		if gap := now.Sub(e.lastAttempt); gap < MinAttemptInterval {
			e.sleep()(MinAttemptInterval - gap)
		}
	}
	e.lastAttempt = e.now()
}

func (e *Engine) record(rec store.SelfSolveRecord) {
	if e.History == nil {
		return
	}
	_ = e.History.RecordSelfSolve(rec) // best-effort: a history write never fails a run
}

func (e *Engine) baseRecord(ev Evidence, d Detection) store.SelfSolveRecord {
	return store.SelfSolveRecord{
		Target: ev.Target, TargetType: ev.TargetType,
		Mode: string(d.Mode), Signature: d.Signature,
	}
}

// orderStrategies puts a history-winning strategy first. The
// lookup prefers an exact-signature "worked" row, then a
// same-type+mode "worked" row, then an "advised" row; "failed"
// rows are never returned by the store, so a previously-failed
// strategy is never promoted — it stays in its default position.
func (e *Engine) orderStrategies(ev Evidence, d Detection, all []Strategy) ([]Strategy, bool, string) {
	if e.History == nil || len(all) == 0 {
		return all, false, ""
	}
	prior, ok, err := e.History.LookupSelfSolve(ev.TargetType, d.Signature, string(d.Mode))
	if err != nil || !ok {
		return all, false, ""
	}
	for i, s := range all {
		if s.Name == prior.Strategy {
			if i == 0 {
				return all, true, prior.Strategy
			}
			ordered := append([]Strategy{all[i]}, append(append([]Strategy{}, all[:i]...), all[i+1:]...)...)
			return ordered, true, prior.Strategy
		}
	}
	return all, false, ""
}

// Advise classifies the evidence, looks history up, and returns
// the recommended first strategy WITHOUT running any live attempt.
// The recommendation is recorded (outcome "advised") so the next
// run can try it first. ok is false when nothing classifies.
func (e *Engine) Advise(ev Evidence) (Outcome, bool) {
	d, ok := Classify(ev)
	if !ok {
		return Outcome{}, false
	}
	dg := Diagnose(d)
	strategies, historyUsed, prior := e.orderStrategies(ev, d, StrategiesFor(d.Mode))
	if len(strategies) == 0 {
		return Outcome{Mode: d.Mode, Action: ActionNeedsUser,
			Detail: dg.Reason, UserStep: dg.UserStep}, true
	}
	first := strategies[0]
	rec := e.baseRecord(ev, d)
	rec.Strategy = first.Name
	rec.Outcome = store.SelfSolveAdvised
	rec.Note = "advised (no live attempt runner): " + first.Detail
	e.record(rec)
	return Outcome{
		Mode: d.Mode, Action: ActionAdvised, Strategy: first.Name,
		Detail:        fmt.Sprintf("%s — recommended strategy first: %s (%s)", dg.Reason, first.Name, first.Detail),
		UserStep:      dg.UserStep,
		HistoryUsed:   historyUsed,
		PriorStrategy: prior,
	}, true
}

// Solve runs the full diagnose → strategy → retry → record loop.
// With a nil Attempt func it degrades to Advise (recommendation
// only, no live attempts). With an Attempt func it tries each
// strategy in order (history winner first), at most
// MaxPerStrategy attempts per strategy and MaxTotalAttempts
// total, with backoff between retries and the 5/sec pacer
// between attempts. Every attempt and its outcome is recorded.
// Only when NO strategy works does it escalate — with exactly one
// user step, never a raw error dump.
func (e *Engine) Solve(ev Evidence) (Outcome, bool) {
	d, ok := Classify(ev)
	if !ok {
		return Outcome{}, false
	}
	dg := Diagnose(d)
	strategies, historyUsed, prior := e.orderStrategies(ev, d, StrategiesFor(d.Mode))
	if len(strategies) == 0 {
		return Outcome{Mode: d.Mode, Action: ActionNeedsUser,
			Detail: dg.Reason, UserStep: dg.UserStep}, true
	}
	if e.Attempt == nil {
		// Advise-only: recommend the first (history-aware)
		// strategy and record the recommendation.
		first := strategies[0]
		rec := e.baseRecord(ev, d)
		rec.Strategy = first.Name
		rec.Outcome = store.SelfSolveAdvised
		rec.Note = "advised (no live attempt runner): " + first.Detail
		e.record(rec)
		return Outcome{
			Mode: d.Mode, Action: ActionAdvised, Strategy: first.Name,
			Detail:        fmt.Sprintf("%s — recommended strategy first: %s (%s)", dg.Reason, first.Name, first.Detail),
			UserStep:      dg.UserStep,
			HistoryUsed:   historyUsed,
			PriorStrategy: prior,
		}, true
	}
	total := 0
	var tried []string
	for _, st := range strategies {
		if total >= e.maxTotal() {
			break
		}
		tried = append(tried, st.Name)
		var lastNote string
		for attempt := 1; attempt <= e.maxPer() && total < e.maxTotal(); attempt++ {
			if attempt > 1 {
				e.sleep()(Backoff(attempt - 1))
			}
			e.waitPacer()
			total++
			res, err := e.Attempt(st, ev)
			note := ""
			if err != nil {
				note = "attempt error: " + truncate(selfheal.Redact(err.Error()), 120)
			} else {
				note = selfheal.Redact(res.Note)
			}
			lastNote = note
			if err == nil && res.OK {
				rec := e.baseRecord(ev, d)
				rec.Strategy = st.Name
				rec.Outcome = store.SelfSolveWorked
				rec.Attempts = attempt
				rec.Note = "worked: " + truncate(note, 160)
				e.record(rec)
				return Outcome{
					Mode: d.Mode, Action: ActionSolved, Strategy: st.Name,
					Detail:   fmt.Sprintf("%s — fixed by strategy %q (%s): %s", dg.Reason, st.Name, st.Detail, truncate(note, 120)),
					Attempts: total, StrategiesTried: tried,
					HistoryUsed: historyUsed, PriorStrategy: prior,
				}, true
			}
		}
		rec := e.baseRecord(ev, d)
		rec.Strategy = st.Name
		rec.Outcome = store.SelfSolveFailed
		rec.Attempts = e.maxPer()
		rec.Note = "failed: " + truncate(lastNote, 160)
		e.record(rec)
	}
	// No strategy worked: escalate with exactly one step.
	// AuthShapeNew is a recorded skip, never a fake result.
	act := terminalAction(d.Mode)
	rec := e.baseRecord(ev, d)
	rec.Strategy = strings.Join(tried, ",")
	rec.Outcome = store.SelfSolveEscalated
	rec.Attempts = total
	rec.Note = "all strategies failed; escalated to user"
	e.record(rec)
	detail := fmt.Sprintf("%s — tried %s (%d attempt(s)); no strategy worked", dg.Reason, strings.Join(tried, ", "), total)
	if act == ActionRecordedSkip {
		detail += " — auth-gated steps recorded as skipped, never faked"
	}
	return Outcome{
		Mode: d.Mode, Action: act, Detail: detail, UserStep: dg.UserStep,
		Attempts: total, StrategiesTried: tried,
		HistoryUsed: historyUsed, PriorStrategy: prior,
	}, true
}

// SolveText is the one-call path for log/error text: classify the
// text, solve it (advise-only when no Attempt func is set). ok is
// false when no NEW mode matched — the caller should try selfheal
// first (known modes) and surface the redacted error itself when
// neither matches.
func (e *Engine) SolveText(text string, target, targetType string) (Outcome, bool) {
	ev := Evidence{Body: text, Stderr: text, Target: target, TargetType: targetType}
	return e.Solve(ev)
}
