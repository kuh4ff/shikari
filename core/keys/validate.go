package keys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Validators (DESIGN.md Appendix A + Batch 1 spike, 2026-11-27).
//
// Rules that bind every validator here:
//   - 10s timeout, 1 retry (on transport error or 5xx only —
//     never on 4xx: retrying a 401 burns nothing but litters logs
//     and, for quota'd providers, can burn quota).
//   - A network error or vendor 5xx NEVER marks a key invalid:
//     it reports StatusUnknown with NetworkError set, and Batch 2
//     pre-flight treats unknown as "could not validate", never
//     as "invalid".
//   - A 429 / quota field of 0 reports StatusQuotaExhausted — the
//     key is NOT invalid, it is out of quota for this period.
//   - Result.Detail never contains a credential value (sanitised
//     against the entry's secrets before return, defense in depth).
//   - Where the vendor returns no lightweight endpoint, the
//     validator reports StatusUnknown with NeedsTool or a spike
//     note and NEVER fakes a verdict (PDCP, Netlas, cloud). `keys test` prints that note verbatim.
//
// Spike results (Batch 1, verified from vendor docs / official
// SDKs — see REPORT.md for sources):
//   - FOFA VERIFIED: GET https://fofa.info/api/v1/info/my
//     ?email=..&key=.. ; {"error": false} is success.
//   - ZoomEye VERIFIED: POST https://api.zoomeye.ai/v2/userinfo,
//     header API-KEY; JSON {"code": 60000} is success.
//   - Hunter VERIFIED: GET https://api.hunter.io/v2/account,
//     header X-API-Key; free call.
//   - Quake VERIFIED: GET https://quake.360.net/api/v3/user/info,
//     header X-QuakeToken; JSON {"code": 0} is success (yaklang
//     + quake-sdk agree on path and header).
//   - CriminalIP VERIFIED with caveat: POST
//     https://api.criminalip.io/v1/user/me, header x-api-key,
//     exists in the official API docs — but the docs gate it to
//     the Starter plan, so a 403 is AMBIGUOUS (plan-gated or
//     invalid) and reports unknown, never invalid. 401 is invalid.
//   - Netlas NOT VERIFIED: the official Python SDK has a
//     profile() call against base https://app.netlas.io, but the
//     exact endpoint path is not established from any vendor
//     source found — the validator reports unknown with a spike
//     note. Never guess an endpoint.
//   - PDCP has NO lightweight endpoint by design (DESIGN §1 A2):
//     validation is one asnmap call (Batch 2/3 tool-call
//     validator); `keys test` says so instead of faking a verdict.

// Result is one live-validation verdict.
type Result struct {
	Status Status
	// Detail is the human-readable verdict (plan, quota, expiry
	// when the vendor returns it). It never contains a credential
	// value.
	Detail string
	// Scopes observed at validation time (GitHub X-OAuth-Scopes),
	// informational; stored on the entry by the caller.
	Scopes []string
	// Expires from the vendor when observed (GitHub expiry header,
	// GitLab self-info). Stored on the entry by the caller.
	Expires *time.Time
	// NeedsTool means validation needs a tool binary, not an HTTP
	// call (PDCP: asnmap). No HTTP request was made.
	NeedsTool bool
	// NetworkError means the verdict is unknown because the
	// request failed (transport error or vendor 5xx after retry).
	// Callers must never mark the key invalid on this.
	NetworkError bool
	// ValidatorNote explains an unknown-by-design verdict
	// ("validator not yet verified", "needs the asnmap binary").
	ValidatorNote string
}

// Client validates credentials against vendor endpoints.
// Bases overrides vendor base URLs per identity (tests point them
// at httptest servers; production leaves Bases empty). HTTP may be
// supplied (tests); nil means a default client with a 10s timeout.
type Client struct {
	HTTP  *http.Client
	Bases map[string]string
	// ToolRunner is the NEXT150 tool-call seam for pdcp/cloud.
	// Tests inject a fake binary runner; production (nil) execs
	// the real binary bounded by context. argv never carries a
	// credential value; secrets travel only in env (pdcp) or the
	// tool's own config file (cloudlist).
	ToolRunner func(ctx context.Context, argv []string, env []string) (stdout, stderr string, exit int, err error)
	// CloudConfigPath overrides the cloudlist provider config
	// location (tests); empty means ~/.config/cloudlist/
	// provider-config.yaml.
	CloudConfigPath string
}

// DefaultClient builds a validator with a 10s timeout and no
// base overrides.
func DefaultClient() *Client {
	return &Client{HTTP: &http.Client{Timeout: 10 * time.Second}}
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (c *Client) baseFor(id, def string) string {
	if c != nil && c.Bases != nil {
		if b, ok := c.Bases[id]; ok && b != "" {
			return strings.TrimSuffix(b, "/")
		}
	}
	return def
}

// Validate live-validates one stored entry. An entry without
// material reports StatusMissing (not an error). Unknown
// identities report StatusUnknown. The result is sanitised
// against the entry's secrets before return.
func (c *Client) Validate(ctx context.Context, id string, e Entry) Result {
	ident, ok := Lookup(id)
	if !ok {
		return Result{Status: StatusUnknown, Detail: fmt.Sprintf("unknown credential identity %q", id)}
	}
	if !e.HasMaterial() {
		return Result{Status: StatusMissing, Detail: "no credential stored for this identity"}
	}
	if err := ValidateShape(id, e); err != nil {
		// A stored value that fails the shape check (e.g. a
		// placeholder written by hand into keys.yaml) is invalid
		// without a network call — but the message names the
		// shape problem, never the value.
		return Result{Status: StatusInvalid, Detail: fmt.Sprintf("stored value fails the shape check: %v", err)}
	}
	var r Result
	switch ident.Validator {
	case "tool:pdcp":
		r = c.validatePDCPToolCall(ctx, e)
	case "none:netlas":
		r = Result{Status: StatusUnknown,
			Detail:        "validator not yet verified — status unknown, never mark invalid (spike note: the official Netlas SDK has a profile() call against https://app.netlas.io, but the exact endpoint path is unverified; see REPORT.md)",
			ValidatorNote: "validator not yet verified"}
	case "none:cloud":
		r = c.validateCloudToolCall(ctx, e)
	case "shodan":
		r = c.validateShodan(ctx, e)
	case "censys_legacy":
		r = c.validateCensysLegacy(ctx, e)
	case "censys_pat":
		r = c.validateCensysPAT(ctx, e)
	case "wpscan":
		r = c.validateWPScan(ctx, e)
	case "github":
		r = c.validateGitHub(ctx, e)
	case "gitlab":
		r = c.validateGitLab(ctx, e)
	case "fofa":
		r = c.validateFOFA(ctx, e)
	case "zoomeye":
		r = c.validateZoomEye(ctx, e)
	case "hunter":
		r = c.validateHunter(ctx, e)
	case "quake":
		r = c.validateQuake(ctx, e)
	case "criminalip":
		r = c.validateCriminalIP(ctx, e)
	default:
		r = Result{Status: StatusUnknown, Detail: "no validator wired for this identity"}
	}
	r.Detail = redactSecrets(r.Detail, e.Secrets())
	return r
}

// --- NEXT150 tool-call validators (pdcp/cloud) ---
//
// One bounded call each. Binding rules unchanged: binary
// absent / timeout / network = unknown (never invalid),
// auth-shaped failure = invalid, 429/quota = quota-exhausted,
// Detail never carries a credential value or (cloud) an
// output count. Lab/fake-tool proof is mapping proof only;
// a live ok needs the user's own key (NEXT154 sitting).

func (c *Client) runTool(ctx context.Context, argv, env []string) (string, string, int, error) {
	if c != nil && c.ToolRunner != nil {
		return c.ToolRunner(ctx, argv, env)
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return "", "", -1, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, argv[1:]...)
	cmd.Env = append(os.Environ(), env...)
	var outBuf, errBuf strings.Builder
	cmd.Stdout = &limitedWriter{w: &outBuf, n: 64 * 1024}
	cmd.Stderr = &limitedWriter{w: &errBuf, n: 64 * 1024}
	err = cmd.Run()
	exit := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exit = ee.ExitCode()
		} else {
			exit = -1
		}
		if ctx.Err() != nil {
			return outBuf.String(), errBuf.String(), exit, ctx.Err()
		}
	}
	return outBuf.String(), errBuf.String(), exit, err
}

type limitedWriter struct {
	w *strings.Builder
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.w.Len() < l.n {
		room := l.n - l.w.Len()
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}

// toolCallVerdict maps one tool call to a Result. okDetail is
// the only success text; tool output itself never lands in
// Detail (count/secret leak guard).
func toolCallVerdict(tool, okDetail, stdout, stderr string, exit int, err error) Result {
	combined := strings.ToLower(stdout + "\n" + stderr)
	if err != nil && exit < 0 {
		if errors.Is(err, exec.ErrNotFound) || strings.Contains(err.Error(), "executable file not found") {
			return Result{Status: StatusUnknown, NeedsTool: true,
				Detail:        "validation needs the " + tool + " binary — not installed, key not marked invalid",
				ValidatorNote: "validation needs the " + tool + " binary"}
		}
		return Result{Status: StatusUnknown, NetworkError: true,
			Detail: "could not validate (" + tool + " call failed: timeout/network) — key not marked invalid"}
	}
	switch {
	case strings.Contains(combined, "429") || strings.Contains(combined, "quota") || strings.Contains(combined, "rate limit"):
		return Result{Status: StatusQuotaExhausted, Detail: tool + " accepted the key but quota/rate limit is exhausted — key is not invalid"}
	case exit == 0 && strings.TrimSpace(stdout) != "":
		return Result{Status: StatusOK, Detail: okDetail}
	case exit == 0:
		// Clean exit, no output: auth was not refused, but no
		// parseable proof either — unknown, never minted ok.
		return Result{Status: StatusUnknown, Detail: tool + " exited cleanly with no output — auth-accept unproven, key not marked invalid"}
	case strings.Contains(combined, "401") || strings.Contains(combined, "403") ||
		strings.Contains(combined, "invalid api key") || strings.Contains(combined, "invalid key") ||
		strings.Contains(combined, "unauthorized") || strings.Contains(combined, "authentication failed") ||
		strings.Contains(combined, "invalid credentials"):
		return Result{Status: StatusInvalid, Detail: tool + " rejected the credential (auth-shaped failure)"}
	default:
		return Result{Status: StatusUnknown, NetworkError: true,
			Detail: "could not validate (" + tool + " call failed without an auth verdict) — key not marked invalid"}
	}
}

func (c *Client) validatePDCPToolCall(ctx context.Context, e Entry) Result {
	// Lightest bounded query on a reserved fixture domain;
	// key via env only, argv carries no credential.
	argv := []string{"asnmap", "-d", "example.com", "-silent"}
	env := []string{"PDCP_API_KEY=" + e.Value}
	stdout, stderr, exit, err := c.runTool(ctx, argv, env)
	if err != nil && exit < 0 && !errors.Is(err, exec.ErrNotFound) &&
		!strings.Contains(err.Error(), "executable file not found") {
		// One retry, transport only (same rule as HTTP).
		stdout, stderr, exit, err = c.runTool(ctx, argv, env)
	}
	return toolCallVerdict("asnmap", "asnmap accepted key", stdout, stderr, exit, err)
}

func (c *Client) validateCloudToolCall(ctx context.Context, e Entry) Result {
	// Read-only auth-accept check against the user's OWN
	// cloud account only (registry shart). No enumeration
	// claim, no output count in Detail, cloud-write class
	// stays behind the approve gate — this call is not it.
	cfg := ""
	if c != nil {
		cfg = c.CloudConfigPath
	}
	if cfg == "" {
		home, herr := os.UserHomeDir()
		if herr == nil {
			cfg = filepath.Join(home, ".config", "cloudlist", "provider-config.yaml")
		}
	}
	if cfg == "" {
		return Result{Status: StatusUnknown, NeedsTool: true,
			Detail:        "no cloud provider configured — configure your own cloud account in cloudlist first; key not marked invalid",
			ValidatorNote: "no cloud provider configured"}
	}
	if _, err := os.Stat(cfg); err != nil {
		return Result{Status: StatusUnknown, NeedsTool: true,
			Detail:        "no cloud provider configured — configure your own cloud account in cloudlist first; key not marked invalid",
			ValidatorNote: "no cloud provider configured"}
	}
	argv := []string{"cloudlist", "-silent"}
	stdout, stderr, exit, err := c.runTool(ctx, argv, nil)
	r := toolCallVerdict("cloudlist", "cloudlist accepted the configured own-account provider (read-only auth check)", stdout, stderr, exit, err)
	if r.Status == StatusUnknown && strings.Contains(r.Detail, "no output") {
		// cloudlist -silent with zero assets is a clean
		// auth-accept on an empty own account.
		r = Result{Status: StatusOK, Detail: "cloudlist accepted the configured own-account provider (read-only auth check)"}
	}
	return r
}

// --- HTTP plumbing ---

type httpResult struct {
	status  int
	body    []byte
	header  http.Header
	network bool // transport error or 5xx after retry
	err     error
}

// do performs one request with 1 retry on transport error or 5xx
// (never on 4xx). The body is capped at 1 MiB.
func (c *Client) do(ctx context.Context, method, rawURL string, headers map[string]string, body io.Reader) httpResult {
	var last httpResult
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return httpResult{network: true, err: ctx.Err()}
			case <-time.After(200 * time.Millisecond):
			}
		}
		var rdr io.Reader
		if body != nil {
			// Re-readable bodies are not needed: validators send
			// empty bodies only.
			rdr = body
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
		if err != nil {
			return httpResult{network: true, err: err}
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("User-Agent", "shikari-keys/1")
		resp, err := c.httpClient().Do(req)
		if err != nil {
			last = httpResult{network: true, err: err}
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		last = httpResult{status: resp.StatusCode, body: data, header: resp.Header}
		if resp.StatusCode < 500 {
			return last
		}
		last.network = true
		last.err = fmt.Errorf("vendor returned HTTP %d", resp.StatusCode)
	}
	return last
}

// statusFromHTTP maps a raw HTTP outcome to a Result status. 401
// is always invalid; 403 is invalid except where the provider's
// own docs make it ambiguous (CriminalIP plan gate — handled by
// that validator, not here); 429 is quota; anything else
// non-200 is unknown, never invalid.
func statusFromHTTP(res httpResult, detailOK string) Result {
	if res.network && res.status == 0 {
		return Result{Status: StatusUnknown, NetworkError: true, Detail: fmt.Sprintf("could not validate (network): %v", res.err)}
	}
	switch res.status {
	case 200:
		return Result{Status: StatusOK, Detail: detailOK}
	case 401:
		return Result{Status: StatusInvalid, Detail: "vendor returned 401 — key is invalid"}
	case 403:
		return Result{Status: StatusInvalid, Detail: "vendor returned 403 — key is valid but lacks the required scope, or is invalid"}
	case 429:
		return Result{Status: StatusQuotaExhausted, Detail: "vendor returned 429 — quota exhausted (key is not invalid)"}
	default:
		if res.status >= 500 {
			return Result{Status: StatusUnknown, NetworkError: true, Detail: fmt.Sprintf("vendor returned HTTP %d — could not validate (network/vendor error), key not marked invalid", res.status)}
		}
		return Result{Status: StatusUnknown, Detail: fmt.Sprintf("vendor returned HTTP %d — unexpected response, key not marked invalid", res.status)}
	}
}

func decodeJSON(data []byte, v any) bool {
	if len(data) == 0 {
		return false
	}
	return json.Unmarshal(data, v) == nil
}

// --- Per-provider validators (Appendix A) ---

func (c *Client) validateShodan(ctx context.Context, e Entry) Result {
	// GET https://api.shodan.io/api-info?key=<KEY> — the key goes
	// in the query string because that is the vendor's own API
	// design (api-info takes ?key=); it never appears in any log
	// or output (Result.Detail is sanitised, and the URL itself
	// is never printed).
	u := c.baseFor("shodan", "https://api.shodan.io") + "/api-info?key=" + url.QueryEscape(e.Value)
	res := c.do(ctx, http.MethodGet, u, nil, nil)
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	var doc struct {
		Plan         string `json:"plan"`
		QueryCredits int    `json:"query_credits"`
		ScanCredits  int    `json:"scan_credits"`
	}
	detail := "Shodan key valid"
	if decodeJSON(res.body, &doc) && doc.Plan != "" {
		detail = fmt.Sprintf("Shodan key valid — plan %s, %d query credits, %d scan credits", doc.Plan, doc.QueryCredits, doc.ScanCredits)
	}
	return Result{Status: StatusOK, Detail: detail}
}

func (c *Client) validateCensysLegacy(ctx context.Context, e Entry) Result {
	// GET https://search.censys.io/api/v2/hosts/8.8.8.8, Basic (ID:Secret).
	u := c.baseFor("censys_legacy", "https://search.censys.io") + "/api/v2/hosts/8.8.8.8"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Result{Status: StatusUnknown, NetworkError: true, Detail: fmt.Sprintf("could not validate (network): %v", err)}
	}
	req.Header.Set("User-Agent", "shikari-keys/1")
	req.SetBasicAuth(e.ID, e.Secret)
	res := c.doWithRequest(ctx, req)
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	return Result{Status: StatusOK, Detail: "Censys legacy credentials valid"}
}

func (c *Client) validateCensysPAT(ctx context.Context, e Entry) Result {
	// GET https://api.platform.censys.io/v3/global/asset/host/8.8.8.8, Bearer PAT.
	u := c.baseFor("censys_pat", "https://api.platform.censys.io") + "/v3/global/asset/host/8.8.8.8"
	res := c.do(ctx, http.MethodGet, u, map[string]string{"Authorization": "Bearer " + e.Value}, nil)
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	return Result{Status: StatusOK, Detail: "Censys PAT valid"}
}

func (c *Client) validateWPScan(ctx context.Context, e Entry) Result {
	// GET https://wpscan.com/api/v3/status, Authorization: Token
	// token=<TOKEN>. Free, consumes no quota (DESIGN §1 A1).
	u := c.baseFor("wpscan", "https://wpscan.com") + "/api/v3/status"
	res := c.do(ctx, http.MethodGet, u, map[string]string{"Authorization": "Token token=" + e.Value}, nil)
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	var doc struct {
		RequestsRemaining *int `json:"requests_remaining"`
		Remaining         *int `json:"remaining"`
	}
	detail := "WPScan key valid (status check is free, no quota consumed)"
	if decodeJSON(res.body, &doc) {
		if doc.RequestsRemaining != nil {
			detail = fmt.Sprintf("WPScan key valid — %d API requests remaining today", *doc.RequestsRemaining)
		} else if doc.Remaining != nil {
			detail = fmt.Sprintf("WPScan key valid — %d API requests remaining today", *doc.Remaining)
		}
	}
	return Result{Status: StatusOK, Detail: detail}
}

func (c *Client) validateGitHub(ctx context.Context, e Entry) Result {
	// GET https://api.github.com/rate_limit, Bearer — no scope
	// required; 5000 limit when authed vs 60 unauthenticated.
	// Then GET /user for the expiry header (403 there means valid
	// but lacks read:user — still ok, expiry unknown).
	base := c.baseFor("github", "https://api.github.com")
	res := c.do(ctx, http.MethodGet, base+"/rate_limit", map[string]string{"Authorization": "Bearer " + e.Value}, nil)
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	var doc struct {
		Rate struct {
			Limit     int `json:"limit"`
			Remaining int `json:"remaining"`
		} `json:"rate"`
	}
	detail := "GitHub token valid"
	if decodeJSON(res.body, &doc) && doc.Rate.Limit > 0 {
		detail = fmt.Sprintf("GitHub token valid — rate limit %d/hour, %d remaining", doc.Rate.Limit, doc.Rate.Remaining)
	}
	r := Result{Status: StatusOK, Detail: detail}
	if scopes := res.header.Get("X-OAuth-Scopes"); scopes != "" {
		for _, s := range strings.Split(scopes, ",") {
			if s = strings.TrimSpace(s); s != "" {
				r.Scopes = append(r.Scopes, s)
			}
		}
	}
	user := c.do(ctx, http.MethodGet, base+"/user", map[string]string{"Authorization": "Bearer " + e.Value}, nil)
	switch user.status {
	case 200:
		if exp := user.header.Get("GitHub-Authentication-Token-Expiration"); exp != "" {
			if t, err := time.Parse(time.RFC3339, exp); err == nil {
				r.Expires = &t
				r.Detail += fmt.Sprintf(", expires %s", t.Format("2006-01-02"))
			} else if t, err := time.Parse("2006-01-02 15:04:05 -0700", exp); err == nil {
				r.Expires = &t
				r.Detail += fmt.Sprintf(", expires %s", t.Format("2006-01-02"))
			}
		}
		if scopes := user.header.Get("X-OAuth-Scopes"); scopes != "" && len(r.Scopes) == 0 {
			for _, s := range strings.Split(scopes, ",") {
				if s = strings.TrimSpace(s); s != "" {
					r.Scopes = append(r.Scopes, s)
				}
			}
		}
	case 401:
		return Result{Status: StatusInvalid, Detail: "vendor returned 401 — token is invalid"}
	case 403:
		r.Detail += " (expiry unknown — token lacks read:user)"
	}
	return r
}

func (c *Client) validateGitLab(ctx context.Context, e Entry) Result {
	// GET https://gitlab.com/api/v4/user, PRIVATE-TOKEN; then
	// GET /api/v4/personal_access_tokens/self for expiry/revoked.
	base := c.baseFor("gitlab", "https://gitlab.com")
	res := c.do(ctx, http.MethodGet, base+"/api/v4/user", map[string]string{"PRIVATE-TOKEN": e.Value}, nil)
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	var doc struct {
		ID       int    `json:"id"`
		Username string `json:"username"`
	}
	detail := "GitLab token valid"
	if decodeJSON(res.body, &doc) && doc.Username != "" {
		detail = fmt.Sprintf("GitLab token valid — user %s (id %d)", doc.Username, doc.ID)
	}
	r := Result{Status: StatusOK, Detail: detail}
	self := c.do(ctx, http.MethodGet, base+"/api/v4/personal_access_tokens/self", map[string]string{"PRIVATE-TOKEN": e.Value}, nil)
	if self.status == 200 {
		var sdoc struct {
			ExpiresAt string `json:"expires_at"`
			Revoked   bool   `json:"revoked"`
			Active    *bool  `json:"active"`
		}
		if decodeJSON(self.body, &sdoc) {
			if sdoc.Revoked || (sdoc.Active != nil && !*sdoc.Active) {
				return Result{Status: StatusExpired, Detail: "GitLab token is revoked"}
			}
			if sdoc.ExpiresAt != "" {
				if t, err := time.Parse("2006-01-02", sdoc.ExpiresAt); err == nil {
					r.Expires = &t
					r.Detail += fmt.Sprintf(", expires %s", t.Format("2006-01-02"))
					if time.Now().After(t) {
						return Result{Status: StatusExpired, Detail: fmt.Sprintf("GitLab token expired %s", t.Format("2006-01-02")), Expires: &t}
					}
				}
			}
		}
	}
	return r
}

func (c *Client) validateFOFA(ctx context.Context, e Entry) Result {
	// GET https://fofa.info/api/v1/info/my?email=..&key=..
	// (spike-verified: GoFOFA AccountInfo fetches "info/my";
	// fofa-api ApiMy = "/api/v1/info/my"). {"error": false} is
	// success; {"error": true, "errmsg": ...} is a bad key. The
	// key goes in the query string because that is the vendor's
	// API design; it never appears in any output.
	u := c.baseFor("fofa", "https://fofa.info") + "/api/v1/info/my?email=" +
		url.QueryEscape(e.ID) + "&key=" + url.QueryEscape(e.Secret)
	res := c.do(ctx, http.MethodGet, u, nil, nil)
	if res.status == 401 || res.status == 403 {
		return Result{Status: StatusInvalid, Detail: fmt.Sprintf("FOFA returned HTTP %d — credentials invalid", res.status)}
	}
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	var doc struct {
		Error  bool   `json:"error"`
		ErrMsg string `json:"errmsg"`
	}
	if decodeJSON(res.body, &doc) {
		if doc.Error {
			msg := doc.ErrMsg
			if msg == "" {
				msg = "credentials invalid"
			}
			return Result{Status: StatusInvalid, Detail: "FOFA: " + msg}
		}
		return Result{Status: StatusOK, Detail: "FOFA credentials valid"}
	}
	return Result{Status: StatusUnknown, Detail: "FOFA returned an unparseable response — key not marked invalid"}
}

func (c *Client) validateZoomEye(ctx context.Context, e Entry) Result {
	// POST https://api.zoomeye.ai/v2/userinfo, header API-KEY.
	// JSON {"code": 60000} is success (official llms-full.txt).
	u := c.baseFor("zoomeye", "https://api.zoomeye.ai") + "/v2/userinfo"
	res := c.do(ctx, http.MethodPost, u, map[string]string{"API-KEY": e.Value}, strings.NewReader(""))
	if res.status == 401 || res.status == 403 {
		return Result{Status: StatusInvalid, Detail: fmt.Sprintf("ZoomEye returned HTTP %d — API key invalid", res.status)}
	}
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	var doc struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if decodeJSON(res.body, &doc) {
		if doc.Code == 60000 {
			return Result{Status: StatusOK, Detail: "ZoomEye API key valid"}
		}
		// Any other numeric code is an unverified error code —
		// never mark invalid on a code whose meaning was not
		// verified against vendor docs.
		return Result{Status: StatusUnknown, Detail: fmt.Sprintf("ZoomEye returned code %d — meaning unverified, key not marked invalid", doc.Code)}
	}
	return Result{Status: StatusUnknown, Detail: "ZoomEye returned an unparseable response — key not marked invalid"}
}

func (c *Client) validateHunter(ctx context.Context, e Entry) Result {
	// GET https://api.hunter.io/v2/account, header X-API-Key.
	// Free call (official docs + llms-full.txt).
	u := c.baseFor("hunter", "https://api.hunter.io") + "/v2/account"
	res := c.do(ctx, http.MethodGet, u, map[string]string{"X-API-Key": e.Value}, nil)
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	var doc struct {
		Data struct {
			PlanName string `json:"plan_name"`
		} `json:"data"`
	}
	detail := "Hunter API key valid"
	if decodeJSON(res.body, &doc) && doc.Data.PlanName != "" {
		detail = fmt.Sprintf("Hunter API key valid — plan %s", doc.Data.PlanName)
	}
	return Result{Status: StatusOK, Detail: detail}
}

func (c *Client) validateQuake(ctx context.Context, e Entry) Result {
	// GET https://quake.360.net/api/v3/user/info, header
	// X-QuakeToken (yaklang + quake-sdk agree). {"code": 0} is
	// success; any other code is unverified → unknown, never invalid.
	u := c.baseFor("quake", "https://quake.360.net") + "/api/v3/user/info"
	res := c.do(ctx, http.MethodGet, u, map[string]string{"X-QuakeToken": e.Value}, nil)
	if res.status == 401 || res.status == 403 {
		return Result{Status: StatusInvalid, Detail: fmt.Sprintf("Quake returned HTTP %d — API key invalid", res.status)}
	}
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	var doc struct {
		Code int `json:"code"`
	}
	if decodeJSON(res.body, &doc) {
		if doc.Code == 0 {
			return Result{Status: StatusOK, Detail: "Quake API key valid"}
		}
		return Result{Status: StatusUnknown, Detail: fmt.Sprintf("Quake returned code %d — meaning unverified, key not marked invalid", doc.Code)}
	}
	return Result{Status: StatusUnknown, Detail: "Quake returned an unparseable response — key not marked invalid"}
}

func (c *Client) validateCriminalIP(ctx context.Context, e Entry) Result {
	// POST https://api.criminalip.io/v1/user/me, header x-api-key
	// (official API docs). CAVEAT: the docs gate this endpoint
	// to the Starter plan, so a 403 is ambiguous (plan-gated or
	// invalid) and reports unknown, never invalid. 401 is invalid.
	u := c.baseFor("criminalip", "https://api.criminalip.io") + "/v1/user/me"
	res := c.do(ctx, http.MethodPost, u, map[string]string{"x-api-key": e.Value}, strings.NewReader(""))
	if res.status == 403 {
		return Result{Status: StatusUnknown, Detail: "CriminalIP returned 403 — ambiguous: the /user/me endpoint needs the Starter plan, so this may be plan-gated rather than an invalid key; key not marked invalid"}
	}
	if res.status != 200 {
		return statusFromHTTP(res, "")
	}
	return Result{Status: StatusOK, Detail: "CriminalIP API key valid"}
}

// doWithRequest is do() for a pre-built request (Basic auth).
// It shares the same 1-retry-on-transport/5xx rule.
func (c *Client) doWithRequest(ctx context.Context, req *http.Request) httpResult {
	var last httpResult
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return httpResult{network: true, err: ctx.Err()}
			case <-time.After(200 * time.Millisecond):
			}
		}
		resp, err := c.httpClient().Do(req.Clone(ctx))
		if err != nil {
			last = httpResult{network: true, err: err}
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		last = httpResult{status: resp.StatusCode, body: data, header: resp.Header}
		if resp.StatusCode < 500 {
			return last
		}
		last.network = true
		last.err = fmt.Errorf("vendor returned HTTP %d", resp.StatusCode)
	}
	return last
}
