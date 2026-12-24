package authz

// authz_test.go — three-way swap driver tests (DESIGN §4.8).
//
// Fixture apps: an object server WITH an ownership check
// (B's session on A's object -> 403, no-session -> 401) and
// the same server WITHOUT the check (B reads A's object ->
// bypassed). The negative control is the same fixture with
// the check re-enabled: bypassed becomes enforced.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/intercept"
)

func testClient() *core.Client {
	return core.NewClient(&core.Scope{
		Target:          "127.0.0.1",
		RateLimitPerSec: 100,
		AllowedMethods:  []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
	})
}

// objectServer is the §4.8 fixture: /api/objects/<id> serves
// object 1 (owner A) and object 2 (owner B). The session
// cookie "session" carries "sess-a" (user A) or "sess-b"
// (user B). With enforce=true the server checks ownership
// (403 on a cross-account read, 401 with no session); with
// enforce=false it serves any object to any session. Every
// response carries a fresh timestamp + CSRF token so the
// normalisation path is exercised on every comparison.
type objectServer struct {
	srv     *httptest.Server
	enforce bool
}

func newObjectServer(t *testing.T, enforce bool) *objectServer {
	t.Helper()
	osrv := &objectServer{enforce: enforce}
	osrv.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		owner := ""
		if c, err := r.Cookie("session"); err == nil {
			switch c.Value {
			case "sess-a":
				owner = "A"
			case "sess-b":
				owner = "B"
			}
		}
		if !strings.HasPrefix(r.URL.Path, "/api/objects/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/objects/")
		objOwner := "A"
		if id == "2" {
			objOwner = "B"
		}
		if owner == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"login required"}`))
			return
		}
		if enforce && owner != objOwner {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"not your object"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%s,"owner":%q,"data":"secret-data-%s","ts":%q,"csrf":%q}`,
			id, objOwner, objOwner, time.Now().Format(time.RFC3339Nano), fmt.Sprintf("csrf-%d", time.Now().UnixNano()))
	}))
	t.Cleanup(osrv.srv.Close)
	return osrv
}

func testSessionFile(account, cookieValue string) *intercept.SessionFile {
	return &intercept.SessionFile{
		Account:    account,
		SessionID:  "test-" + account,
		CapturedAt: time.Now(),
		Source:     "test",
		Hosts: map[string]intercept.SessionHost{
			"127.0.0.1": {Cookies: map[string]string{"session": cookieValue}},
		},
	}
}

// writeRunDir writes a minimal R1 run dir: requests.jsonl
// with one GET /api/objects/1 (account A's object, auth
// required) plus session files for A and B.
func writeRunDir(t *testing.T, srvURL string) (string, *intercept.RecordedRequest) {
	t.Helper()
	u, err := url.Parse(srvURL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	dir := t.TempDir()
	req := &intercept.RecordedRequest{
		ID: "req-test-1", Ts: time.Now(), SessionID: "test:A",
		Method: "GET", URL: srvURL + "/api/objects/1",
		Host: u.Host, Path: "/api/objects/1",
		Query: map[string][]string{}, Headers: map[string]string{},
		Cookies:  map[string]string{"session": "[REDACTED:session]"},
		Body:     intercept.ParsedBody{Kind: "empty"},
		AuthType: "cookie", StateChanging: false, AuthRequired: true,
		ParamClasses: map[string]string{"path[3]": "id-like"},
	}
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), append(data, '\n'), 0o644); err != nil {
		t.Fatalf("write requests.jsonl: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "responses.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("write responses.jsonl: %v", err)
	}
	return dir, req
}

func readReplay(t *testing.T, dir, runID string) []*Record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "replay", "authz-"+runID+".json"))
	if err != nil {
		t.Fatalf("read replay file: %v", err)
	}
	var recs []*Record
	if err := json.Unmarshal(data, &recs); err != nil {
		t.Fatalf("parse replay file: %v", err)
	}
	return recs
}

func TestThreeWaySwapEnforced(t *testing.T) {
	srv := newObjectServer(t, true) // ownership check ON
	dir, _ := writeRunDir(t, srv.srv.URL)
	d := &Driver{
		Client: testClient(), ThinkTime: time.Millisecond,
		AccountA: "A", AccountB: "B",
		SessionA: testSessionFile("A", "sess-a"),
		SessionB: testSessionFile("B", "sess-b"),
	}
	sum, err := d.Run(dir, "test-enforced")
	if err != nil {
		t.Fatalf("driver Run: %v", err)
	}
	if sum.AuthzNotRun {
		t.Fatalf("authz not run: %s", sum.NotRunReason)
	}
	all := readReplay(t, dir, "test-enforced")
	var recs []*Record
	for _, r := range all {
		if r.Kind == "swap" {
			recs = append(recs, r)
		}
	}
	if len(recs) != 1 {
		t.Fatalf("want 1 swap record (+ wave4-C swap-cell matrix rows), got %d swap of %d total", len(recs), len(all))
	}
	if sum.Swap == nil || sum.Swap.CellsPlanned == 0 {
		t.Fatalf("wave4-C swap matrix summary missing: %+v", sum.Swap)
	}
	rec := recs[0]
	if rec.Verdict != "enforced" {
		t.Errorf("verdict = %q, want enforced (B got %d, baseline %d, sim %.3f)",
			rec.Verdict, rec.AccountB.Status, rec.Baseline.Status, rec.Similarity)
	}
	if rec.Baseline.Status != 200 {
		t.Errorf("baseline status = %d, want 200", rec.Baseline.Status)
	}
	if rec.AccountB.Status != 403 {
		t.Errorf("B status = %d, want 403", rec.AccountB.Status)
	}
	if rec.NoSession.Status != 401 {
		t.Errorf("no-session status = %d, want 401", rec.NoSession.Status)
	}
	if sum.DistinctBypassed != 0 {
		t.Errorf("distinct bypassed = %d, want 0", sum.DistinctBypassed)
	}
}

func TestThreeWaySwapBypassed(t *testing.T) {
	srv := newObjectServer(t, false) // ownership check OFF (broken)
	dir, _ := writeRunDir(t, srv.srv.URL)
	d := &Driver{
		Client: testClient(), ThinkTime: time.Millisecond,
		AccountA: "A", AccountB: "B",
		SessionA: testSessionFile("A", "sess-a"),
		SessionB: testSessionFile("B", "sess-b"),
	}
	sum, err := d.Run(dir, "test-bypassed")
	if err != nil {
		t.Fatalf("driver Run: %v", err)
	}
	all := readReplay(t, dir, "test-bypassed")
	var recs []*Record
	for _, r := range all {
		if r.Kind == "swap" {
			recs = append(recs, r)
		}
	}
	if len(recs) != 1 {
		t.Fatalf("want 1 swap record (+ wave4-C swap-cell matrix rows), got %d swap of %d total", len(recs), len(all))
	}
	rec := recs[0]
	if rec.Verdict != "bypassed" {
		t.Errorf("verdict = %q, want bypassed (B %d, baseline %d, sim %.3f, objects %v)",
			rec.Verdict, rec.AccountB.Status, rec.Baseline.Status, rec.Similarity, rec.ObjectIDs)
	}
	if rec.Similarity < SimilarityThreshold {
		t.Errorf("similarity = %.3f, want >= %.2f (dynamic fields must normalise away)", rec.Similarity, SimilarityThreshold)
	}
	if len(rec.ObjectIDs) == 0 {
		t.Errorf("no object IDs recorded in the B response — bypassed needs the other account's object")
	}
	if sum.DistinctBypassed != 1 {
		t.Errorf("distinct bypassed = %d, want 1", sum.DistinctBypassed)
	}
	// Candidates file must hold the bypassed row.
	cand, err := os.ReadFile(filepath.Join(dir, "authz-candidates.md"))
	if err != nil {
		t.Fatalf("read candidates: %v", err)
	}
	if !strings.Contains(string(cand), "bypassed") {
		t.Errorf("candidates file does not mention the bypassed verdict")
	}
	if core.LooksLikeSecret(string(cand)) {
		t.Errorf("candidates file trips LooksLikeSecret")
	}
}

// Negative control (§4.8): the SAME fixture with the
// ownership check re-enabled turns bypassed into enforced.
func TestNegativeControlOwnershipCheckReEnabled(t *testing.T) {
	for _, tc := range []struct {
		enforce bool
		want    string
	}{
		{false, "bypassed"},
		{true, "enforced"},
	} {
		srv := newObjectServer(t, tc.enforce)
		dir, _ := writeRunDir(t, srv.srv.URL)
		d := &Driver{
			Client: testClient(), ThinkTime: time.Millisecond,
			AccountA: "A", AccountB: "B",
			SessionA: testSessionFile("A", "sess-a"),
			SessionB: testSessionFile("B", "sess-b"),
		}
		if _, err := d.Run(dir, "test-negctl"); err != nil {
			t.Fatalf("driver Run (enforce=%v): %v", tc.enforce, err)
		}
		recs := readReplay(t, dir, "test-negctl")
		if recs[0].Verdict != tc.want {
			t.Errorf("enforce=%v: verdict = %q, want %q", tc.enforce, recs[0].Verdict, tc.want)
		}
	}
}

func TestNoSessionEnforced(t *testing.T) {
	// No-session arm alone: the unauthenticated replay of an
	// auth-required endpoint must be 401 (enforced), and the
	// driver must still record the swap verdict from the B arm.
	srv := newObjectServer(t, true)
	dir, _ := writeRunDir(t, srv.srv.URL)
	d := &Driver{
		Client: testClient(), ThinkTime: time.Millisecond,
		AccountA: "A", AccountB: "B",
		SessionA: testSessionFile("A", "sess-a"),
		SessionB: testSessionFile("B", "sess-b"),
	}
	if _, err := d.Run(dir, "test-nosession"); err != nil {
		t.Fatalf("driver Run: %v", err)
	}
	recs := readReplay(t, dir, "test-nosession")
	if recs[0].NoSession == nil || recs[0].NoSession.Status != 401 {
		t.Errorf("no-session status = %v, want 401", recs[0].NoSession)
	}
}

func TestDynamicFieldExclusion(t *testing.T) {
	a := `{"id":1,"owner":"A","data":"secret-data-A","ts":"2026-12-01T00:00:00Z","csrf":"abc123"}`
	b := `{"id":1,"owner":"A","data":"secret-data-A","ts":"2026-12-01T00:00:01Z","csrf":"def456"}`
	if v, sim := CompareBodies(a, b); v != "same" {
		t.Errorf("timestamp/CSRF-only difference compares as %q (sim %.3f), want same", v, sim)
	}
	c := `{"id":1,"owner":"A","data":"OTHER-DATA","ts":"2026-12-01T00:00:00Z","csrf":"abc123"}`
	if v, sim := CompareBodies(a, c); v != "differs" {
		t.Errorf("data-field difference compares as %q (sim %.3f), want differs", v, sim)
	}
}

func TestVerdictEmptyListEnforced(t *testing.T) {
	base := &ArmResult{Arm: "baseline", Status: 200, Body: `{"id":1,"owner":"A","data":"x"}`}
	b := &ArmResult{Arm: "account-b", Status: 200, Body: `{"data":[]}`}
	if got := VerdictFor(base, b, false); got != "enforced" {
		t.Errorf("200 with an empty list verdict = %q, want enforced", got)
	}
}

func TestVerdictNeedsReview(t *testing.T) {
	// Same status, similar body, but no object evidence:
	// ambiguous, never bypassed.
	base := &ArmResult{Arm: "baseline", Status: 200, Body: `{"ok":true,"ts":"2026-12-01T00:00:00Z"}`}
	b := &ArmResult{Arm: "account-b", Status: 200, Body: `{"ok":true,"ts":"2026-12-01T00:00:01Z"}`}
	if got := VerdictFor(base, b, false); got != "needs-review" {
		t.Errorf("same-status similar body without object verdict = %q, want needs-review", got)
	}
	// Redirect-to-login vs 200 confusion is needs-review.
	redir := &ArmResult{Arm: "account-b", Status: 302, Body: ""}
	if got := VerdictFor(base, redir, false); got != "needs-review" {
		t.Errorf("redirect vs 200 verdict = %q, want needs-review", got)
	}
	// Stale session is inherited, never silently refreshed:
	// a dead BASELINE (A's own session) stales the verdict,
	// and a login redirect on the B arm stales it too — but
	// a plain 401 on the B arm is enforced, not stale.
	staleBase := &ArmResult{Arm: "baseline", Status: 401, Body: "", Stale: true}
	if got := VerdictFor(staleBase, b, false); got != "stale-session" {
		t.Errorf("dead-baseline verdict = %q, want stale-session", got)
	}
	redirB := &ArmResult{Arm: "account-b", Status: 302, Body: "", LoginRedirect: true}
	if got := VerdictFor(base, redirB, false); got != "stale-session" {
		t.Errorf("login-redirect B verdict = %q, want stale-session", got)
	}
	plain401 := &ArmResult{Arm: "account-b", Status: 401, Body: `{"error":"forbidden"}`, Stale: true}
	if got := VerdictFor(base, plain401, false); got != "enforced" {
		t.Errorf("plain-401 B verdict = %q, want enforced (a 401 denial is enforcement, not staleness)", got)
	}
}

func TestDriverNotRunWithoutSessions(t *testing.T) {
	srv := newObjectServer(t, true)
	dir, _ := writeRunDir(t, srv.srv.URL)
	d := &Driver{Client: testClient(), ThinkTime: time.Millisecond, AccountA: "A", AccountB: "B"}
	sum, err := d.Run(dir, "test-nosess")
	if err != nil {
		t.Fatalf("driver Run: %v", err)
	}
	if !sum.AuthzNotRun {
		t.Errorf("authz ran without any session — must report sessions: 0, authz not run")
	}
	if !strings.Contains(sum.NotRunReason, "sessions: 0, authz not run") {
		t.Errorf("not-run reason = %q, want the sessions: 0 wording", sum.NotRunReason)
	}
	if sum.SessionsLoaded != 0 {
		t.Errorf("sessions loaded = %d, want 0", sum.SessionsLoaded)
	}
}

func TestDriverRefusesStateChangingWithoutApprove(t *testing.T) {
	srv := newObjectServer(t, true)
	dir, _ := writeRunDir(t, srv.srv.URL)
	// Rewrite the request as a state-changing POST.
	u, _ := url.Parse(srv.srv.URL)
	req := &intercept.RecordedRequest{
		ID: "req-test-post", Ts: time.Now(), SessionID: "test:A",
		Method: "POST", URL: srv.srv.URL + "/api/objects/1",
		Host: u.Host, Path: "/api/objects/1",
		Query: map[string][]string{}, Headers: map[string]string{},
		Cookies:  map[string]string{},
		Body:     intercept.ParsedBody{Kind: "empty"},
		AuthType: "cookie", StateChanging: true, AuthRequired: true,
		ParamClasses: map[string]string{},
	}
	data, _ := json.Marshal(req)
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), append(data, '\n'), 0o644); err != nil {
		t.Fatalf("write requests.jsonl: %v", err)
	}
	d := &Driver{
		Client: testClient(), ThinkTime: time.Millisecond, Approved: false,
		AccountA: "A", AccountB: "B",
		SessionA: testSessionFile("A", "sess-a"),
		SessionB: testSessionFile("B", "sess-b"),
	}
	sum, err := d.Run(dir, "test-refused")
	if err != nil {
		t.Fatalf("driver Run: %v", err)
	}
	if sum.Refused != 1 {
		t.Errorf("refused = %d, want 1", sum.Refused)
	}
	recs := readReplay(t, dir, "test-refused")
	if recs[0].Verdict != "error" || recs[0].Baseline != nil {
		t.Errorf("refused replay verdict = %q (baseline %v), want error with nothing sent", recs[0].Verdict, recs[0].Baseline)
	}
}

func TestReplayOrderFilteredFirstAndLimit(t *testing.T) {
	now := time.Now()
	mk := func(id string, filtered bool, ts time.Time) *intercept.RecordedRequest {
		return &intercept.RecordedRequest{ID: id, Ts: ts, Method: "GET",
			URL: "http://127.0.0.1/x", Host: "127.0.0.1", Path: "/x",
			AuthRequired: filtered, StateChanging: false}
	}
	ordered := orderRequests([]*intercept.RecordedRequest{
		mk("req-rest-1", false, now),
		mk("req-filt-1", true, now.Add(time.Second)),
		mk("req-filt-2", true, now),
		mk("req-rest-2", false, now.Add(2*time.Second)),
	})
	if ordered[0].ID != "req-filt-2" || ordered[1].ID != "req-filt-1" {
		t.Errorf("filtered set does not come first in Ts order: got %s, %s", ordered[0].ID, ordered[1].ID)
	}
	if ordered[2].ID != "req-rest-1" || ordered[3].ID != "req-rest-2" {
		t.Errorf("rest set order wrong: got %s, %s", ordered[2].ID, ordered[3].ID)
	}
}

func TestDriverLimitCapsReplay(t *testing.T) {
	srv := newObjectServer(t, true)
	dir, _ := writeRunDir(t, srv.srv.URL)
	// Add a second recorded request (B's own object).
	u, _ := url.Parse(srv.srv.URL)
	req2 := &intercept.RecordedRequest{
		ID: "req-test-2", Ts: time.Now().Add(time.Second), SessionID: "test:A",
		Method: "GET", URL: srv.srv.URL + "/api/objects/2",
		Host: u.Host, Path: "/api/objects/2",
		Query: map[string][]string{}, Headers: map[string]string{},
		Cookies:  map[string]string{},
		Body:     intercept.ParsedBody{Kind: "empty"},
		AuthType: "cookie", StateChanging: false, AuthRequired: true,
		ParamClasses: map[string]string{},
	}
	f, err := os.OpenFile(filepath.Join(dir, "requests.jsonl"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open requests.jsonl: %v", err)
	}
	data, _ := json.Marshal(req2)
	if _, err := f.Write(append(data, '\n')); err != nil {
		t.Fatalf("append request: %v", err)
	}
	f.Close()
	d := &Driver{
		Client: testClient(), ThinkTime: time.Millisecond, Limit: 1,
		AccountA: "A", AccountB: "B",
		SessionA: testSessionFile("A", "sess-a"),
		SessionB: testSessionFile("B", "sess-b"),
	}
	sum, err := d.Run(dir, "test-limit")
	if err != nil {
		t.Fatalf("driver Run: %v", err)
	}
	if sum.RequestsReplayed != 1 {
		t.Errorf("replayed = %d, want 1 (limit 1)", sum.RequestsReplayed)
	}
	if sum.RequestsSkippedLimit != 1 {
		t.Errorf("skipped by limit = %d, want 1", sum.RequestsSkippedLimit)
	}
	if sum.Limit != 1 {
		t.Errorf("summary limit = %d, want 1", sum.Limit)
	}
}

func TestDriverOutputsHaveNoSecrets(t *testing.T) {
	srv := newObjectServer(t, false)
	dir, _ := writeRunDir(t, srv.srv.URL)
	d := &Driver{
		Client: testClient(), ThinkTime: time.Millisecond,
		AccountA: "A", AccountB: "B",
		SessionA: testSessionFile("A", "sess-a"),
		SessionB: testSessionFile("B", "sess-b"),
	}
	sum, err := d.Run(dir, "test-secrets")
	if err != nil {
		t.Fatalf("driver Run: %v", err)
	}
	if sum.SecretHits != 0 {
		t.Errorf("secret hits in outputs = %d, want 0", sum.SecretHits)
	}
	for _, p := range []string{
		filepath.Join(dir, "replay", "authz-test-secrets.json"),
		filepath.Join(dir, "objects.jsonl"),
		filepath.Join(dir, "role-matrix.json"),
		filepath.Join(dir, "authz-candidates.md"),
		filepath.Join(dir, "summary.json"),
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if core.LooksLikeSecret(string(b)) {
			t.Errorf("%s trips LooksLikeSecret", p)
		}
		if strings.Contains(string(b), "sess-a") || strings.Contains(string(b), "sess-b") {
			t.Errorf("%s contains a live session value", p)
		}
	}
}

// signTestJWT builds an HS256 JWT in tests (never a real
// credential — the secret is "test-secret").
func signTestJWT(t *testing.T, secret string, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	unsigned := header + "." + payload
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(unsigned))
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestJWTTamperAcceptedIsCandidate(t *testing.T) {
	// Lax fixture: accepts alg-none tokens.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token := BearerToken(auth)
		parts := strings.Split(token, ".")
		if len(parts) == 3 && parts[2] == "" {
			// alg-none accepted (broken fixture).
			w.Write([]byte(`{"id":1,"owner":"A","data":"secret-data-A"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	token := signTestJWT(t, "test-secret", map[string]any{"sub": "A", "role": "user", "exp": time.Now().Add(time.Hour).Unix()})
	u, _ := url.Parse(srv.URL)
	req := &intercept.RecordedRequest{
		ID: "req-jwt-1", Ts: time.Now(), SessionID: "test:A",
		Method: "GET", URL: srv.URL + "/api/objects/1",
		Host: u.Host, Path: "/api/objects/1",
		Query: map[string][]string{}, Headers: map[string]string{},
		Cookies:  map[string]string{},
		Body:     intercept.ParsedBody{Kind: "empty"},
		AuthType: "bearer", StateChanging: false, AuthRequired: true,
	}
	sf := &intercept.SessionFile{
		Account: "A", SessionID: "test-A", CapturedAt: time.Now(), Source: "test",
		Hosts: map[string]intercept.SessionHost{
			"127.0.0.1": {Headers: map[string]string{"Authorization": "Bearer " + token}},
		},
	}
	d := &Driver{Client: testClient(), ThinkTime: time.Millisecond, Approved: true, AccountA: "A", SessionA: sf}
	recs, _, jwtRun, _ := d.runJWT(req, &ArmResult{Arm: "baseline", Status: 200, Body: `{"id":1,"owner":"A","data":"secret-data-A"}`}, SendParams{}, false)
	if jwtRun == 0 {
		t.Fatalf("no JWT cases ran")
	}
	found := false
	for _, r := range recs {
		if r.Mutation != nil && strings.Contains(strings.Join(r.Notes, " "), "alg-none") && r.Verdict == "bypassed" {
			found = true
		}
	}
	if !found {
		t.Errorf("alg-none against the lax fixture produced no bypassed JWT record (records: %d)", len(recs))
	}
}

// Negative control (§4.8): the same JWT tamper against a
// strict fixture (rejects unsigned tokens) produces no
// candidate — the candidate disappears when the flaw is gone.
func TestJWTNegativeControlStrictFixture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	token := signTestJWT(t, "test-secret", map[string]any{"sub": "A", "role": "user", "exp": time.Now().Add(time.Hour).Unix()})
	u, _ := url.Parse(srv.URL)
	req := &intercept.RecordedRequest{
		ID: "req-jwt-2", Ts: time.Now(), SessionID: "test:A",
		Method: "GET", URL: srv.URL + "/api/objects/1",
		Host: u.Host, Path: "/api/objects/1",
		Query: map[string][]string{}, Headers: map[string]string{},
		Cookies:  map[string]string{},
		Body:     intercept.ParsedBody{Kind: "empty"},
		AuthType: "bearer", StateChanging: false, AuthRequired: true,
	}
	sf := &intercept.SessionFile{
		Account: "A", SessionID: "test-A", CapturedAt: time.Now(), Source: "test",
		Hosts: map[string]intercept.SessionHost{
			"127.0.0.1": {Headers: map[string]string{"Authorization": "Bearer " + token}},
		},
	}
	d := &Driver{Client: testClient(), ThinkTime: time.Millisecond, Approved: true, AccountA: "A", SessionA: sf}
	recs, _, _, jwtCand := d.runJWT(req, &ArmResult{Arm: "baseline", Status: 200, Body: `{"id":1,"owner":"A","data":"x"}`}, SendParams{}, false)
	if jwtCand != 0 {
		t.Errorf("strict fixture produced %d JWT candidates, want 0", jwtCand)
	}
	for _, r := range recs {
		if r.Verdict == "bypassed" {
			t.Errorf("strict fixture produced a bypassed JWT record (%v)", r.Notes)
		}
	}
}
