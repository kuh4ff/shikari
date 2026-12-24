package flow

// refresh.go — the operator-marked refresh macro (DESIGN
// §5.3, PQ-5, R-6 ruling).
//
// The macro is a recorded login sequence, by request IDs,
// marked by the operator with `shikari flow --mark-refresh
// <id...>` and stored as refresh-macro.json in the run dir:
// {request_ids, marked_from_run_id, marked_at}. IDs are
// validated against the run's own requests.jsonl — IDs from
// another run are REJECTED, not silently accepted (request
// IDs embed <run-id>).
//
// On stale-session, R3 — and only R3 — may run the macro
// once per flow, then retry the step exactly once. If the
// retry is still stale, the flow is stale-session and stops.
// The macro itself must be operator-marked, never
// auto-discovered as "looks like a login".
//
// R-6 ruling (coordinator): a macro replayed from a
// PREVIOUS run's JSONL rebuilds from the redacted record —
// secret fields (passwords, OTPs) go out as
// "[REDACTED:...]" placeholders. If a macro step contains a
// redacted secret field, the macro is
// "macro-unreplayable: redacted-credentials" — recorded,
// NOT silently attempted; the flow reports stale-session
// with that reason. Macro replay works from disk only when
// the login is cookie/session-based (the session file
// supplies live cookies) or the steps carry no secret fields
// (fixture apps use this path for T6). R3 MUST NOT invent a
// password store.
//
// A macro login that mints a NEW session cookie updates
// the in-memory session copy only (Set-Cookie captured from
// the login response via SendRaw); the 0600 session file on
// disk is never rewritten by R3.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/intercept"
)

// RefreshMacro is the stored marking (PQ-5).
type RefreshMacro struct {
	RequestIDs      []string  `json:"request_ids"`
	MarkedFromRunID string    `json:"marked_from_run_id"`
	MarkedAt        time.Time `json:"marked_at"`
}

// flowRefresh tracks the once-per-flow refresh state: the
// macro runs at most once per flow, then the step is
// retried exactly once.
type flowRefresh struct {
	refreshed bool
	refreshes int
	retries   int
	macroNote string
}

// MarkRefreshMacro validates request IDs against the run's
// own requests.jsonl and writes refresh-macro.json in the
// run dir. An ID that does not belong to this run is
// rejected with an error — never silently accepted.
func MarkRefreshMacro(runDir string, ids []string, runID string) error {
	if len(ids) == 0 {
		return fmt.Errorf("flow: --mark-refresh needs at least one request ID")
	}
	reqs, err := LoadRequests(runDir)
	if err != nil {
		return err
	}
	byID := ByID(reqs)
	for _, id := range ids {
		if _, ok := byID[id]; !ok {
			return fmt.Errorf("flow: --mark-refresh %q is not a request in this run (IDs embed <run-id>; IDs from another run are rejected)", id)
		}
	}
	macro := RefreshMacro{
		RequestIDs:      ids,
		MarkedFromRunID: runID,
		MarkedAt:        time.Now(),
	}
	data, err := json.MarshalIndent(macro, "", "  ")
	if err != nil {
		return fmt.Errorf("flow: marshal refresh-macro.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "refresh-macro.json"), data, 0o644); err != nil {
		return fmt.Errorf("flow: write refresh-macro.json: %w", err)
	}
	return nil
}

// LoadRefreshMacro reads refresh-macro.json from the run
// dir. (nil, nil) means no macro is marked — no refresh
// happens, and the flow reports stale-session (R1 policy
// preserved).
func LoadRefreshMacro(runDir string) (*RefreshMacro, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "refresh-macro.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("flow: read refresh-macro.json: %w", err)
	}
	var macro RefreshMacro
	if err := json.Unmarshal(data, &macro); err != nil {
		return nil, fmt.Errorf("flow: parse refresh-macro.json: %w", err)
	}
	return &macro, nil
}

// secretFieldRe matches the redaction name rule (DESIGN
// §2.4): token|secret|password|passwd|pwd|auth|session|
// csrf|api[_-]?key|private.
func isSecretFieldName(name string) bool {
	lower := strings.ToLower(name)
	for _, sub := range []string{"token", "secret", "password", "passwd", "pwd", "auth", "session", "csrf", "apikey", "api-key", "api_key", "private"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// HasRedactedSecret reports whether a recorded request
// carries a redacted placeholder in a secret-named field
// (R-6): its replay from disk would send "[REDACTED:...]"
// as the password/OTP, so the macro step is unreplayable.
// A redacted value in a NON-secret field (e.g. a
// redacted free-text field) does not trip this — the
// BuildSendParams refusal still applies to any redacted
// body at send time.
func HasRedactedSecret(req *intercept.RecordedRequest) bool {
	if req == nil || !strings.Contains(req.BodyRaw, "[REDACTED:") {
		return false
	}
	// A secret-named JSON/form key in the body.
	if req.Body.Kind == "json" {
		for name := range req.Body.JSON {
			if isSecretFieldName(name) {
				return true
			}
		}
	}
	if req.Body.Kind == "form" {
		for name := range req.Body.Form {
			if isSecretFieldName(name) {
				return true
			}
		}
	}
	// Fallback: a secret name anywhere in the raw body
	// next to a redacted placeholder.
	lower := strings.ToLower(req.BodyRaw)
	for _, sub := range []string{"password", "passwd", "otp", "secret", "token"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// CloneSessionFile deep-copies a session file so macro
// refresh can update cookies in memory without mutating
// the operator's loaded session (and never the file on
// disk).
func CloneSessionFile(sf *intercept.SessionFile) *intercept.SessionFile {
	if sf == nil {
		return nil
	}
	out := *sf
	out.Hosts = map[string]intercept.SessionHost{}
	for host, sh := range sf.Hosts {
		nh := intercept.SessionHost{}
		if sh.Cookies != nil {
			nh.Cookies = map[string]string{}
			for k, v := range sh.Cookies {
				nh.Cookies[k] = v
			}
		}
		if sh.Headers != nil {
			nh.Headers = map[string]string{}
			for k, v := range sh.Headers {
				nh.Headers[k] = v
			}
		}
		out.Hosts[host] = nh
	}
	return &out
}

// captureSetCookies folds a response's Set-Cookie headers
// into the in-memory session file for the request's host.
// The session file on disk is never touched.
func captureSetCookies(sf *intercept.SessionFile, req *intercept.RecordedRequest, res *core.Result) {
	if sf == nil || req == nil || res == nil {
		return
	}
	// Store under the BARE host (no port): SessionHeaders
	// looks up the bare host after SplitHostPort, so a
	// "127.0.0.1:PORT" key would never be found again.
	host := strings.ToLower(req.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	sh := sf.Hosts[host]
	if sh.Cookies == nil {
		sh.Cookies = map[string]string{}
	}
	for _, raw := range res.Headers.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(raw)
		if err != nil || c.Name == "" {
			continue
		}
		sh.Cookies[c.Name] = c.Value
	}
	sf.Hosts[host] = sh
}

// RunMacro replays the operator-marked login sequence in
// order with the given session (nil = no session: a fresh
// login). It returns the session to use afterwards (the
// same pointer, mutated in place with any Set-Cookie the
// login minted, or a new session built from Set-Cookie when
// sf was nil), whether the macro ran, and a reason when it
// did not run. The R-6 check runs FIRST: a macro step with
// a redacted secret field is "macro-unreplayable:
// redacted-credentials" — recorded, never attempted, and
// NO request is sent.
func RunMacro(sender *Sender, macro *RefreshMacro, byID map[string]*intercept.RecordedRequest, sf *intercept.SessionFile) (*intercept.SessionFile, bool, string) {
	if macro == nil || len(macro.RequestIDs) == 0 {
		return sf, false, "no refresh macro marked"
	}
	var steps []*intercept.RecordedRequest
	for _, id := range macro.RequestIDs {
		req, ok := byID[id]
		if !ok {
			return sf, false, fmt.Sprintf("refresh macro references unknown request %q", id)
		}
		steps = append(steps, req)
	}
	for _, req := range steps {
		if HasRedactedSecret(req) {
			return sf, false, "macro-unreplayable: redacted-credentials"
		}
	}
	working := sf
	if working == nil {
		working = &intercept.SessionFile{
			Account: "macro", SessionID: "macro",
			CapturedAt: time.Now(), Source: "refresh-macro",
			Hosts: map[string]intercept.SessionHost{},
		}
	}
	for i, req := range steps {
		if i > 0 {
			sender.SleepThink()
		}
		armRes, raw := sender.SendRaw(req, working, "macro")
		if armRes.Error != "" {
			return working, false, fmt.Sprintf("refresh macro step %s failed: %s", req.ID, armRes.Error)
		}
		if raw != nil {
			captureSetCookies(working, req, raw)
		}
	}
	return working, true, ""
}
