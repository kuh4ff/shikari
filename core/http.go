package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"shikari/core/events"
	"shikari/core/proxy"
	"strings"
	"sync"
	"time"
)

// Client is the ONLY way SHIKARI sends a request. Every request passes
// the Scope Guard first, then the rate limiter. Hunters never send
// requests directly, and AI never sends requests at all.
//
// HTTP is the normal client (follows redirects, as the passive hunters
// expect). noRedirect is the same client with redirect-following
// disabled: payload probes use it so a 3xx can never carry a request
// to an off-scope host (open-redirect payloads point at external
// hosts by design; the Location header is inspected, never followed).
type Client struct {
	Scope      *Scope
	HTTP       *http.Client
	noRedirect *http.Client
	// Pool is the Resilience Phase A proxy pool (nil =
	// direct connection, today's behaviour). Set by the
	// hunt command from config/proxies.yaml; every other
	// command leaves it nil.
	Pool            *proxy.Pool
	proxyMu         sync.Mutex
	proxyHTTP       map[string]*http.Client
	proxyNoRedirect map[string]*http.Client
	// H1User is the resolved HackerOne username (plan/74): every
	// request this client sends carries
	// "X-Bug-Bounty: HackerOne-<H1User>". Resolved in NewClient
	// from scope.yaml `h1_user` / $SHIKARI_H1_USER / default.
	H1User string
	// CacheGET opts this client into the GET dedup cache.
	// Default OFF: a cached GET is stale state, and stateful
	// checks (race state reads, login verdicts, cache-poison
	// baselines, token randomness) must always hit the wire.
	// Only idempotent discovery fetches may opt in.
	CacheGET bool
	// Resolver is the DNS resolver + rebinding pin guard for
	// this client (wave7 Worker C). Exported for doctor/lab
	// proof and stats; hunters never resolve directly.
	Resolver *DNSResolver
	// BudgetEndpoints opts this client into the per-path
	// endpoint budget (wordlist-tail cut). Default OFF:
	// validate/re-probe and deep probers legitimately exceed
	// it, and a global budget let param-mining starve them.
	BudgetEndpoints bool
	// CaptureLabel attributes exchanges from this client in the
	// session book (hunter/tool name). Empty = package label.
	CaptureLabel string
	// Pair context (remaining-D): when an IDOR swap hunter sets
	// these, every exchange from this client carries the pair-id
	// fields the test-a/test-b diff joins on. PrincipalID is a
	// label (test-a/test-b/anon), never a cookie/token value;
	// ObjectRef is hashed at capture. Empty = unpaired.
	PairID      string
	PairRole    string
	PrincipalID string
	ObjectRef   string
	// TargetID / Budget / ExchangeSink bind this client to one
	// target tab (multi-target isolation, core/targetctx.go):
	// exchanges stamp target_id and land in that target's own
	// capture store, and every request reserves from that
	// target's budget before the shared host limiter. All zero
	// = legacy single-target behaviour, unchanged.
	TargetID     string
	Budget       *TargetBudget
	ExchangeSink func(Exchange)
	// Ctx, when set, cancels the rate-gate wait and the wire
	// request (hunt stop). Nil = no cancellation (legacy).
	Ctx context.Context
}

// WithContext returns a client sharing scope/transport/budget
// with c but cancelling gate waits and requests with ctx.
func (c *Client) WithContext(ctx context.Context) *Client {
	if c == nil {
		return nil
	}
	return &Client{
		Scope: c.Scope, HTTP: c.HTTP, noRedirect: c.noRedirect,
		Pool:      c.Pool,
		proxyHTTP: map[string]*http.Client{}, proxyNoRedirect: map[string]*http.Client{},
		H1User: c.H1User, CacheGET: c.CacheGET, Resolver: c.Resolver,
		BudgetEndpoints: c.BudgetEndpoints, CaptureLabel: c.CaptureLabel,
		PairID: c.PairID, PairRole: c.PairRole, PrincipalID: c.PrincipalID, ObjectRef: c.ObjectRef,
		TargetID: c.TargetID, Budget: c.Budget, ExchangeSink: c.ExchangeSink,
		Ctx: ctx,
	}
}

// NewClient builds a rate-limited client from a loaded scope.
func NewClient(s *Scope) *Client {
	if s == nil {
		s = &Scope{} // fail-closed: HostAllowed denies everything
	}
	// Rate cap lives in the global host gate (hard 5/sec
	// even if Validate was skipped); no per-client ticker.
	h1User, _ := ResolveH1User(s.H1User)
	// DNS pinning (wave7 Worker C): when pinning is on, both
	// clients dial only scope-checked, validated, pinned IPs
	// (rebinding guard; redirect dials to out-of-scope hosts
	// are refused at connect). TLS SNI/cert and Host still use
	// the original hostname. The pinned transport is direct:
	// an env proxy would resolve at the proxy and defeat the
	// pin, so it is not honoured on this path (the explicit
	// proxy Pool, when configured, still replaces the client
	// per request and resolves at the proxy - see proxyClient).
	// Pin off (SHIKARI_DNS_PIN=0) keeps the default transport.
	resolver := NewDNSResolver(DNSConfigFromScope(s))
	var transport http.RoundTripper
	if resolver.Config().Pin {
		transport = &http.Transport{
			Proxy:                 nil,
			DialContext:           resolver.DialContext(s),
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
	}
	return &Client{
		Scope:           s,
		H1User:          h1User,
		Resolver:        resolver,
		proxyHTTP:       map[string]*http.Client{},
		proxyNoRedirect: map[string]*http.Client{},
		HTTP:            &http.Client{Timeout: 15 * time.Second, Transport: transport, CheckRedirect: scopeRedirectChecker(s)},
		noRedirect: &http.Client{
			Timeout:   15 * time.Second,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// scopeRedirectChecker refuses any redirect hop that leaves
// scope (host, blocked path, non-http scheme) or exceeds 10
// hops. Without it the following client carried requests -
// and the scope guard's authority - to out-of-scope hosts
// the initial-URL check never saw (lane D P0).
func scopeRedirectChecker(s *Scope) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("scope guard: too many redirects (%d)", len(via))
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return fmt.Errorf("scope guard: redirect scheme %q refused", req.URL.Scheme)
		}
		if s == nil || !s.HostAllowed(req.URL.Hostname()) {
			return fmt.Errorf("scope guard: redirect to out-of-scope host %s refused", req.URL.Hostname())
		}
		if s.PathBlocked(req.URL.Path) {
			return fmt.Errorf("scope guard: redirect to blocked path %s refused", req.URL.Path)
		}
		// Deepwave: each redirect hop is a real request to
		// the host; pace it on the global per-host gate.
		// Before, one paced request could fan out to 10
		// unpaced hops (11x the scope rate on a redirect
		// chain). A gate error (429 breaker / ctx cancel)
		// refuses the hop by name.
		if err := hostGateWaitCtx(req.Context(), req.URL.Hostname(), s.RateLimitPerSec); err != nil {
			return fmt.Errorf("scope guard: redirect hop rate gate: %w", err)
		}
		return nil
	}
}

// WithPairContext returns a client sharing scope/transport/
// budget/sink with c but stamping the given pair context on
// every captured exchange (improvement 5: pair-id capture).
// The original client is untouched, so parallel arms never
// race on pair fields. PrincipalID is a label, never a secret.
func (c *Client) WithPairContext(pairID, pairRole, principalID, objectRef string) *Client {
	if c == nil {
		return nil
	}
	return &Client{
		Scope: c.Scope, HTTP: c.HTTP, noRedirect: c.noRedirect,
		Pool:      c.Pool,
		proxyHTTP: map[string]*http.Client{}, proxyNoRedirect: map[string]*http.Client{},
		H1User: c.H1User, CacheGET: false, Resolver: c.Resolver,
		BudgetEndpoints: c.BudgetEndpoints, CaptureLabel: c.CaptureLabel,
		PairID: pairID, PairRole: pairRole, PrincipalID: principalID, ObjectRef: objectRef,
		TargetID: c.TargetID, Budget: c.Budget, ExchangeSink: c.ExchangeSink,
		Ctx: c.Ctx,
	}
}

// recordExchange stamps the owning target tab and routes to
// that target's capture store when bound; unbound clients keep
// the legacy global capture sink.
func (c *Client) recordExchange(ex Exchange) {
	if ex.TargetID == "" {
		ex.TargetID = c.TargetID
	}
	if c.ExchangeSink != nil {
		c.ExchangeSink(ex)
		return
	}
	RecordExchange(ex)
}

// Result is a redacted, stored-safe HTTP result.
type Result struct {
	URL        string
	FinalURL   string // post-redirect URL of the request that produced this result (resp.Request.URL after the client followed redirects; == URL when no redirect happened). Empty only for Results built without a live request (test fixtures) — never reject on an empty FinalURL.
	Method     string
	Status     int
	Headers    http.Header
	Body       string // redacted (GetFullRaw excepted), truncated to 64 KiB (GetFull: 4 MiB)
	BodyLength int
	Truncated  bool // true when the body was cut at the fetch limit
	Duration   time.Duration
	Timing     *TimingSplit // httptrace waterfall split (remaining-D)
}

// Get performs a scope-checked, rate-limited GET. Destructive methods
// are refused unless the scope explicitly allows them AND the caller
// passes approved=true (human approval gate, L0).
func (c *Client) Get(rawURL string) (*Result, error) {
	return c.Do("GET", rawURL, false)
}

// GetWithCookie is Get with a user-supplied test-session cookie.
// The cookie value is never logged or stored (see Redact).
func (c *Client) GetWithCookie(rawURL, cookie string) (*Result, error) {
	return c.DoWithCookie("GET", rawURL, false, cookie)
}

// GetFull is Get with a 4 MiB body limit, for JS chunk fetching only
// (FetchJSChunks). The normal 64 KiB cap would cut large bundles
// mid-file and hide sinks past the cut — the h16 re-test caught this
// (plan/22). Every other hunter keeps the 64 KiB evidence cap.
func (c *Client) GetFull(rawURL string) (*Result, error) {
	return c.doLimit("GET", rawURL, false, "", 4*1024*1024, nil, false, nil, "", "", true)
}

// GetFullNoRedirectWithHeaders is GetFull with extra headers
// and NO redirect following (lane B schema discovery): an
// OpenAPI document routinely exceeds the 64 KiB evidence cap
// (truncated JSON parses as "no spec"), and own-account auth
// headers must never auto-follow a redirect to another host —
// the caller re-fetches a same-host hop explicitly or drops it.
func (c *Client) GetFullNoRedirectWithHeaders(rawURL string, headers map[string]string) (*Result, error) {
	return c.doLimit("GET", rawURL, false, "", 4*1024*1024, headers, true, nil, "", "", true)
}

// PostJSONFullWithHeaders is PostJSONWithHeaders with the
// 4 MiB cap, for GraphQL introspection responses (a real
// schema exceeds 64 KiB; truncation reads as "disabled").
// Same scope/approval/rate gates; no redirect following.
func (c *Client) PostJSONFullWithHeaders(rawURL string, body []byte, headers map[string]string, approved bool) (*Result, error) {
	return c.doLimit("POST", rawURL, approved, "", 4*1024*1024, headers, true, body, "application/json", "", true)
}

// GetFullRaw is GetFull with redaction SKIPPED: the returned Body is
// the raw response body, unredacted. SCANNER-ONLY — the only callers
// are the secret-scanner staging functions in modules/external
// (stageGitTextFiles, stageSecretJS, stageOneSecretFile). It runs the
// IDENTICAL scope-checked, rate-limited, X-Bug-Bounty-header-carrying
// path as GetFull (same doLimit, same 4 MiB cap); the only difference
// is that Redact is not applied to the body.
//
// Why this exists (wire-all Phase 2, Batch 3): the secret scanners
// (gitleaks, jsluice, jsleak, jsubfinder) scan staged files for
// secrets — but GetFull redacts the body first, so a token in an
// email-shaped URL (ghp_...@github.com in .git/config) or an
// apiKey:/Bearer shape in JS is stripped before the scanner ever
// sees it, and the scanner correctly finds nothing. The staged
// files live in a temp dir that the caller deletes after the run,
// and candidates carry sha256 hashes only — the raw body is never
// logged, stored, or emitted. Do NOT call this for any other
// purpose: every other fetch keeps the redacted GetFull default.
// Enforced by TestGetFullRawCallersRestricted (root package).
func (c *Client) GetFullRaw(rawURL string) (*Result, error) {
	return c.doLimit("GET", rawURL, false, "", 4*1024*1024, nil, false, nil, "", "", false)
}

// PostJSON sends a scope-checked, rate-limited POST with a JSON body.
// Like every non-GET/HEAD method it is refused unless approved=true
// (human approval gate, L0) AND the method is in scope.yaml
// `allowed`. The only caller that passes approved=true is the
// payload prober, under `hunt --payloads --approve payloads`
// (plan/25). The response is returned as-is (no redirect following),
// so the caller can inspect a 3xx Location without ever requesting
// the (possibly off-scope) target.
func (c *Client) PostJSON(rawURL string, body []byte, approved bool) (*Result, error) {
	return c.DoJSON("POST", rawURL, body, approved)
}

// DoJSON is PostJSON for any JSON method (POST, PUT, PATCH): same
// scope check, same approval gate, same no-redirect response. The
// method must still be in scope.yaml `allowed` — the gate is the
// method list, not the caller.
func (c *Client) DoJSON(method, rawURL string, body []byte, approved bool) (*Result, error) {
	return c.doLimit(method, rawURL, approved, "", 64*1024, nil, true, body, "application/json", "", true)
}

// PostForm sends a scope-checked, rate-limited POST with a
// form-encoded body (application/x-www-form-urlencoded).
// Same approval gate as PostJSON: refused unless approved=true
// AND the method is in scope.yaml `allowed`. Added for the
// plan/88 SSRF deep runner, which probes POST form sinks.
func (c *Client) PostForm(rawURL string, form url.Values, approved bool) (*Result, error) {
	return c.doLimit("POST", rawURL, approved, "", 64*1024, nil, true, []byte(form.Encode()), "application/x-www-form-urlencoded", "", true)
}

// PostFormRaw sends a scope-checked, rate-limited POST with a raw
// form-encoded body (application/x-www-form-urlencoded). Same
// approval gate as PostForm. Added for the plan/88 HPP deep runner,
// which must send a field twice (url.Values cannot hold a
// duplicated key).
func (c *Client) PostFormRaw(rawURL string, body []byte, approved bool) (*Result, error) {
	return c.doLimit("POST", rawURL, approved, "", 64*1024, nil, true, body, "application/x-www-form-urlencoded", "", true)
}

// PostFormWithHeaders is PostForm with extra request headers
// (Resilience Phase B: the WAF-bypass header variant sends a
// browser-like User-Agent on a POST point). Same approval gate
// as PostForm. Headers are set after the defaults, so an
// explicit header wins — except X-Bug-Bounty, which doLimit
// always sets last.
func (c *Client) PostFormWithHeaders(rawURL string, form url.Values, headers map[string]string, approved bool) (*Result, error) {
	return c.doLimit("POST", rawURL, approved, "", 64*1024, headers, true, []byte(form.Encode()), "application/x-www-form-urlencoded", "", true)
}

// PostJSONWithHeaders is PostJSON with extra request headers
// (Resilience Phase B: the WAF-bypass header variant on a POST
// JSON point). Same approval gate as PostJSON.
func (c *Client) PostJSONWithHeaders(rawURL string, body []byte, headers map[string]string, approved bool) (*Result, error) {
	return c.doLimit("POST", rawURL, approved, "", 64*1024, headers, true, body, "application/json", "", true)
}

// Pace waits for one rate-limiter tick. Used by probers that dial
// outside doLimit (the WebSocket handshake probe) so they still obey
// the scope's 5/sec pacing.
func (c *Client) Pace() {
	if c == nil || c.Scope == nil {
		return
	}
	// Deepwave: was a per-client time.Tick channel (one
	// unstoppable ticker leaked per NewClient, and a private
	// budget beside the global per-host bucket). Pace now
	// waits on the same global host gate every send uses,
	// ctx-cancellable via the client context.
	_ = hostGateWaitCtx(c.Ctx, c.Scope.Target, c.Scope.RateLimitPerSec)
}

// H1Header is the exact X-Bug-Bounty value this client sends on
// every request ("HackerOne-<username>"), for dry-run printing.
func (c *Client) H1Header() string { return H1HeaderValue(c.H1User) }

// GetNoRedirect is Get with redirect-following disabled: the 3xx
// response is returned as-is, so the caller can inspect the Location
// header without ever requesting the (possibly off-scope) target.
// Payload probes use this for every request.
func (c *Client) GetNoRedirect(rawURL string) (*Result, error) {
	return c.doLimit("GET", rawURL, false, "", 64*1024, nil, true, nil, "", "", true)
}

// GetWithHeaders is Get with extra request headers (cache probing:
// H13 sends unkeyed-header candidates). Headers are set after the
// defaults, so an explicit header wins over the default User-Agent.
func (c *Client) GetWithHeaders(rawURL string, headers map[string]string) (*Result, error) {
	return c.doLimit("GET", rawURL, false, "", 64*1024, headers, false, nil, "", "", true)
}

// GetNoRedirectWithHeaders combines both: extra headers, no redirect
// following. Used by the H13 cache probe.
func (c *Client) GetNoRedirectWithHeaders(rawURL string, headers map[string]string) (*Result, error) {
	return c.doLimit("GET", rawURL, false, "", 64*1024, headers, true, nil, "", "", true)
}

// GetWithHost is Get with an alternate request Host header
// (plan/38 BC41 virtual hosts). The request still goes to the
// in-scope URL host — only the Host header changes. The override
// must be the URL host itself, the scope target, a subdomain of the
// scope target, or "localhost" for a loopback target; anything else
// is refused by the scope guard in doLimit. Go's transport drops a
// "Host" entry set via Header.Set, so this is the only way to send
// one (Batch B found this the hard way).
func (c *Client) GetWithHost(rawURL, host string) (*Result, error) {
	return c.doLimit("GET", rawURL, false, "", 64*1024, nil, false, nil, "", host, true)
}

// Do is the single send path.
func (c *Client) Do(method, rawURL string, approved bool) (*Result, error) {
	return c.DoWithCookie(method, rawURL, approved, "")
}

// DoWithCookie is the single send path with an optional session cookie.
func (c *Client) DoWithCookie(method, rawURL string, approved bool, cookie string) (*Result, error) {
	return c.doLimit(method, rawURL, approved, cookie, 64*1024, nil, false, nil, "", "", true)
}

// DoRaw is the Repeater's send path (R1, DESIGN.md §3.4): one
// request with caller-supplied headers + body + content type,
// no redirect following, response redacted. The method, headers
// and body come from a RecordedRequest (or a mutation of it) —
// the caller owns the exactly-one-field mutation; DoRaw sends
// exactly what it is given. Scope guard, approval gate and the
// 5/sec limiter apply exactly as for every other send path.
// A "Cookie" entry in headers is sent as the Cookie header;
// a "Host" entry is ignored by Go's transport (the request
// Host stays the in-scope URL host), which is the correct
// behaviour for a replay.
func (c *Client) DoRaw(method, rawURL string, headers map[string]string, body []byte, contentType string, approved bool) (*Result, error) {
	return c.doLimit(method, rawURL, approved, "", 64*1024, headers, true, body, contentType, "", true)
}

// DoRawExtract is DoRaw plus an in-core body extractor
// (NEXT55, bare token= creation jawab): extract runs
// INSIDE core on the raw response body BEFORE Redact,
// and only its two returned strings leave core. The
// Result body, the capture exchange and every log stay
// redacted exactly as DoRaw — Redact/secretParamRe are
// untouched, nothing is weakened. Why: a share-creation
// answer in bare form/INI token= shape (or a JSON url
// carrying ?token=) was masked by secretParamRe in the
// transport before the hunter could parse it, so an
// accepted creation read not-decided (the URL-query
// shape even parsed the redaction placeholder as the
// token and read rejected-clean). share_token= slipped
// through only because "_" makes no word boundary —
// inconsistent, not a boundary. The extracted pair is
// the guest URL + token the hunter already holds in
// memory for every other creation shape (hash-only in
// records, never printed). HUNTER-ONLY: the sole caller
// is the share-link creation arm behind --approve
// share-write; enforced by
// TestDoRawExtractCallersRestricted (root package). A
// panicking extractor yields empty strings, never a
// crash and never the raw body.
func (c *Client) DoRawExtract(method, rawURL string, headers map[string]string, body []byte, contentType string, approved bool, extract func(body string) (string, string)) (*Result, string, string, error) {
	return c.doLimitExtract(method, rawURL, approved, "", 64*1024, headers, true, body, contentType, "", true, extract)
}

// doLimit is the single send path with an explicit body limit.
// headers are extra request headers (nil = none); noRedirect selects
// the client that returns 3xx responses instead of following them.
// reqBody is the request body (nil = none); contentType is set when
// reqBody is non-nil ("" = no Content-Type header). hostOverride
// ("") sets req.Host — the request still goes to the in-scope URL
// host; the override must be the URL host, the scope target, a
// subdomain of the target, or "localhost" for a loopback target.
func (c *Client) doLimit(method, rawURL string, approved bool, cookie string, limit int64, headers map[string]string, noRedirect bool, reqBody []byte, contentType string, hostOverride string, redact bool) (*Result, error) {
	res, _, _, err := c.doLimitExtract(method, rawURL, approved, cookie, limit, headers, noRedirect, reqBody, contentType, hostOverride, redact, nil)
	return res, err
}

// doLimitExtract is doLimit with an optional in-core
// extractor (DoRawExtract): extract sees the raw body
// before redaction, its pair is returned beside the
// redacted Result. extract==nil is exactly doLimit.
func (c *Client) doLimitExtract(method, rawURL string, approved bool, cookie string, limit int64, headers map[string]string, noRedirect bool, reqBody []byte, contentType string, hostOverride string, redact bool, extract func(body string) (string, string)) (*Result, string, string, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", "", fmt.Errorf("parse url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, "", "", fmt.Errorf("scope guard: scheme %q refused (http/https only)", u.Scheme)
	}
	if c == nil || !c.Scope.HostAllowed(u.Hostname()) {
		return nil, "", "", fmt.Errorf("scope guard: host %s is out of scope", u.Hostname())
	}
	if c.Scope.PathBlocked(u.Path) {
		return nil, "", "", fmt.Errorf("scope guard: path %s is blocked", u.Path)
	}
	if !c.Scope.MethodAllowed(method) {
		return nil, "", "", fmt.Errorf("scope guard: method %s not allowed", method)
	}
	if method != "GET" && method != "HEAD" && !approved {
		return nil, "", "", fmt.Errorf("approval gate: %s requires human approval", method)
	}
	// Wave5 P0: GLOBAL per-host token bucket + 429 circuit
	// breaker, shared across every client/hunter in-process.
	// The old per-client tick let N hunters aggregate far
	// past the scope cap and a 429 changed nothing.
	// Dedup cache: identical plain GETs within TTL never
	// re-hit the host (same coverage, fewer requests).
	// Cache key must never cross redaction/limit variants:
	// GetFullRaw (raw, scanner-only) and GetFull (redacted)
	// sharing an entry leaked unredacted bodies. Only the
	// plain redacted 64 KiB GET shape is cacheable, and only
	// for clients that explicitly opt in (CacheGET).
	cacheable := c.CacheGET && method == "GET" && cookie == "" &&
		len(headers) == 0 && hostOverride == "" && !noRedirect &&
		redact && extract == nil && limit == 64*1024 && c.Pool == nil
	if cacheable {
		if cached, ok := getCacheLookup(rawURL); ok {
			c.recordExchange(Exchange{Label: c.CaptureLabel, Method: method, URL: rawURL,
				Status: cached.Status, Verdict: "cached", RespBody: cached.Body,
				PairID: c.PairID, PairRole: c.PairRole, PrincipalID: c.PrincipalID, ObjectRef: c.ObjectRef,
				Timing: UnavailableTiming("dedup-cache hit; no wire request")})
			return cached, "", "", nil
		}
	}
	if c.BudgetEndpoints {
		if err := endpointBudgetCheck(u.Hostname(), u.Path); err != nil {
			return nil, "", "", err
		}
	}
	if err := c.Budget.Reserve(1); err != nil {
		return nil, "", "", err
	}
	if err := hostGateWaitCtx(c.Ctx, u.Hostname(), c.Scope.RateLimitPerSec); err != nil {
		ctrBlocked.Add(1)
		return nil, "", "", err
	}
	ctrRequests.Add(1)
	start := time.Now()
	var bodyReader io.Reader
	if reqBody != nil {
		bodyReader = bytes.NewReader(reqBody)
	}
	reqCtx := c.Ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, bodyReader)
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("User-Agent", UserAgent())
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// Redirect hops are scope-checked by scopeRedirectChecker
	// on every following client (direct + proxy).
	// X-Bug-Bounty (plan/74): HackerOne's program requires this
	// header on ALL testing traffic. It is set LAST, after any
	// caller-supplied headers, so a hunter can never drop or
	// override it by accident — the policy header always wins.
	// It is also set on redirect-following requests: Go re-sends
	// non-sensitive headers on same-host redirects; a cross-host
	// redirect target is a pre-existing scope-guard gap (the guard
	// checks only the initial URL), not something this header
	// introduces. The username is not a secret — it is the public
	// HackerOne handle and is printed by `shikari h1 --dry-run`.
	if c.H1User != "" {
		req.Header.Set("X-Bug-Bounty", H1HeaderValue(c.H1User))
	}
	if hostOverride != "" {
		// Host-header override (BC41): the override is a header
		// value only — the TCP connection still goes to the
		// in-scope URL host. Refuse anything not derived from the
		// target, so a Host header can never smuggle a request to
		// a third-party host.
		// Deepwave: the old suffix rule allowed ANY
		// subdomain of the target as Host override,
		// including an explicitly out-of-scope subdomain
		// (vhost routing then serves the OOS app from the
		// in-scope IP). The override must itself pass
		// HostAllowed (out_of_scope wins), or be the
		// loopback-localhost lab shape.
		ho := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostOverride), "."))
		allowed := c.Scope.HostAllowed(ho) ||
			(ho == "localhost" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"))
		if !allowed {
			return nil, "", "", fmt.Errorf("scope guard: Host override %s is not derived from target %s", hostOverride, c.Scope.Target)
		}
		req.Host = hostOverride
	}
	hc := c.HTTP
	if noRedirect {
		hc = c.noRedirect
	}
	// Resilience Phase A (proxy): select the proxy for
	// this request AFTER the scope guard and the rate
	// limiter above - a proxy never bypasses scope and
	// never raises the 5/sec cap. A nil/empty pool
	// returns a nil client and the request goes direct,
	// exactly as today.
	var proxyURL *url.URL
	if pc, pu := c.proxyClient(noRedirect); pc != nil {
		hc = pc
		proxyURL = pu
	}
	reqHeadersSnap := CaptureHeaders(req.Header)
	// Waterfall (remaining-D): httptrace split on the single send
	// path. Trace state is per-request; redirect hops accumulate.
	tt, ctrace := newTimingTrace(start)
	// Parent the trace on the REQUEST context: Background here
	// silently dropped Client.Ctx cancellation, so hunt stop
	// never aborted an in-flight request (remaining Lane C).
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), ctrace))
	resp, err := hc.Do(req)
	if err != nil {
		// A failed proxy goes into cooldown (the pool
		// never hammers a dead proxy). No retry in Phase
		// A - the error is returned exactly as a direct
		// failure is.
		if proxyURL != nil {
			c.Pool.ReportFailure(proxyURL)
		}
		// Plan/83: every request the client sends is one
		// request_sent event (method + redacted URL + status 0 +
		// ms — never headers or bodies). No-op when no emitter
		// is set (plain CLI runs, unit tests).
		events.Emit(events.Request(method, Redact(rawURL), 0, time.Since(start).Milliseconds()))
		c.recordExchange(Exchange{Label: c.CaptureLabel, Method: method, URL: rawURL,
			DurationMS: time.Since(start).Milliseconds(), ReqHeaders: reqHeadersSnap,
			ReqBody: string(reqBody), Error: err.Error(),
			PairID: c.PairID, PairRole: c.PairRole, PrincipalID: c.PrincipalID, ObjectRef: c.ObjectRef,
			Timing: tt.finish(time.Now())})
		return nil, "", "", fmt.Errorf("request: %w", err)
	}
	defer resp.Body.Close()
	hostGateReport(u.Hostname(), resp.StatusCode, resp.Header.Get("Retry-After"))
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		ctr4xx.Add(1)
	}
	if resp.StatusCode == 429 {
		ctr429.Add(1)
	}
	// Resilience Phase C C1 (§1.4): the proxy's outcome is
	// recorded now that a response exists. A 429 records
	// `limited` (ReportLimited — a single 429 cools nothing;
	// 3+ consecutive 429s cool the proxy and switch away
	// mid-window, R5). Any other status — 2xx/3xx, 4xx, 5xx —
	// records success: the proxy worked (TCP+TLS+proxy
	// handshake done, a response came back), so fails resets
	// to 0 and the score sees an ok outcome.
	if proxyURL != nil {
		if resp.StatusCode == 429 {
			c.Pool.ReportLimited(proxyURL)
		} else {
			c.Pool.ReportSuccess(proxyURL)
		}
	}
	// Read one byte past the limit so we can honestly report truncation.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", "", err
	}
	truncated := int64(len(raw)) > limit
	body := raw
	if truncated {
		body = raw[:limit]
	}
	events.Emit(events.Request(method, Redact(rawURL), resp.StatusCode, time.Since(start).Milliseconds()))
	bodyStr := string(body)
	// NEXT55: extractor runs on the raw body inside core,
	// before redaction; only its pair leaves. Result and
	// capture below carry the redacted bodyStr as always.
	extractA, extractB := "", ""
	if extract != nil {
		func() {
			defer func() { _ = recover() }()
			extractA, extractB = extract(bodyStr)
		}()
	}
	if redact {
		bodyStr = Redact(bodyStr)
	}
	result := &Result{
		URL:        rawURL,
		FinalURL:   resp.Request.URL.String(),
		Method:     method,
		Status:     resp.StatusCode,
		Headers:    resp.Header,
		Body:       bodyStr,
		BodyLength: len(body),
		Truncated:  truncated,
		Duration:   time.Since(start),
		Timing:     tt.finish(time.Now()),
	}
	c.recordExchange(Exchange{Label: c.CaptureLabel, Method: method, URL: rawURL,
		FinalURL: result.FinalURL, Status: resp.StatusCode,
		DurationMS: result.Duration.Milliseconds(), ReqHeaders: reqHeadersSnap,
		ReqBody: string(reqBody), RespHeaders: CaptureHeaders(resp.Header),
		RespBody: bodyStr, BodyBytes: len(body), Truncated: truncated,
		PairID: c.PairID, PairRole: c.PairRole, PrincipalID: c.PrincipalID, ObjectRef: c.ObjectRef,
		Timing: result.Timing})
	if cacheable {
		getCacheStore(rawURL, result)
	}
	return result, extractA, extractB, nil
}

// proxyClient returns the per-proxy client for this
// request (and the proxy URL it uses), or (nil, nil) for a
// direct connection: no pool, an empty pool, or every proxy
// in cooldown. The request still goes out, direct, rather
// than failing the hunt for lack of a proxy. Transports are
// cached per proxy (proxy package), so connections through
// the same proxy are pooled instead of re-dialled.
func (c *Client) proxyClient(noRedirect bool) (*http.Client, *url.URL) {
	if c.Pool == nil || c.Pool.Len() == 0 {
		return nil, nil
	}
	u := c.Pool.Select()
	if u == nil {
		return nil, nil
	}
	key := u.String()
	c.proxyMu.Lock()
	defer c.proxyMu.Unlock()
	cache := c.proxyHTTP
	if noRedirect {
		cache = c.proxyNoRedirect
	}
	if hc, ok := cache[key]; ok {
		return hc, u
	}
	hc := proxy.ClientFor(u, noRedirect)
	if !noRedirect {
		hc.CheckRedirect = scopeRedirectChecker(c.Scope)
	}
	cache[key] = hc
	return hc, u
}

// IsBlocked reports whether a result looks like a WAF block, not a fix.
// A 403 / Access Denied is logged BLOCKED, never FIXED.
func IsBlocked(r *Result) bool {
	if r == nil {
		return false
	}
	if r.Status == 403 {
		return true
	}
	return strings.Contains(strings.ToLower(r.Body), "access denied") ||
		strings.Contains(strings.ToLower(r.Body), "request blocked")
}
