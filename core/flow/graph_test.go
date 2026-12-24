package flow

// graph_test.go — flow learning tests (T1, T9, T10, T13,
// T15, T16) + the shared fixture helpers for the whole
// core/flow test package.
//
// Fixture apps are httptest-based, defined here (the R2
// pattern: "both fixture apps are in the test tree"). The
// fixture server is DETERMINISTIC per session: create
// always yields object "42", so a recorded flow's requests
// replay identically against a fresh server — the object
// IDs in the recording are the IDs the fixture serves.
// Every response carries a fresh timestamp + CSRF token so
// the normalisation path is exercised on every comparison.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// flowFixture is the shared deterministic fixture app.
// enforce=true: the server checks step order (share/read
// need a prior create in the same session) and a second
// share is 409. enforce=false: any valid session may call
// any step (the deliberately-broken app).
// deleteReal=true: DELETE really removes the object (proper
// behaviour); false: DELETE is a no-op (resurrection).
// checkoutMode: "accept" (store the mutated price),
// "reject" (400 on any price change), "echo" (echo the
// mutated price but store the original).
type flowFixture struct {
	srv          *httptest.Server
	mu           sync.Mutex
	counts       map[string]int
	enforce      bool
	deleteReal   bool
	checkoutMode string
	state        map[string]*sessionState
	objects      map[string]bool
	owner        map[string]string
	revoked      map[string]bool
	stale        map[string]bool
	reactivate   bool // login with a stale cookie revives it (default true; false models a dead login)
	freshN       int
}

type sessionState struct {
	created    bool
	shared     bool
	price      string
	couponUsed bool
}

func newFlowFixture(t *testing.T, enforce, deleteReal bool, checkoutMode string) *flowFixture {
	t.Helper()
	fx := &flowFixture{
		counts:       map[string]int{},
		enforce:      enforce,
		deleteReal:   deleteReal,
		checkoutMode: checkoutMode,
		state:        map[string]*sessionState{},
		objects:      map[string]bool{"42": true},
		owner:        map[string]string{"42": "sess-a"},
		revoked:      map[string]bool{},
		stale:        map[string]bool{"sess-stale": true},
		reactivate:   true,
	}
	fx.state["sess-a"] = &sessionState{price: "10.00"}
	fx.state["sess-b"] = &sessionState{price: "10.00"}
	fx.srv = httptest.NewServer(http.HandlerFunc(fx.handle))
	t.Cleanup(fx.srv.Close)
	return fx
}

func (fx *flowFixture) url() string { return fx.srv.URL }

func (fx *flowFixture) hitCount(path string) int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.counts[path]
}

func (fx *flowFixture) writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"ts":%q,"csrf":%q,%s}`, time.Now().Format(time.RFC3339Nano), fmt.Sprintf("csrf-%d", time.Now().UnixNano()), body)
}

func (fx *flowFixture) handle(w http.ResponseWriter, r *http.Request) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.counts[r.URL.Path]++
	cookie := ""
	if c, err := r.Cookie("session"); err == nil {
		cookie = c.Value
	}
	// Login: no secret fields in the recorded body
	// (username only), so the macro is replayable from
	// disk (R-6 cookie/session path).
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		if cookie == "sess-stale" {
			if !fx.reactivate {
				// The login itself fails: the session is
				// dead and the macro cannot revive it.
				fx.writeJSON(w, 401, `"error":"session expired"`)
				return
			}
			// Reactivate the stale session: the macro
			// login with the stale cookie revives it.
			fx.stale["sess-stale"] = false
			fx.writeJSON(w, 200, `"status":"logged-in"`)
			return
		}
		if cookie != "" && !fx.stale[cookie] {
			fx.writeJSON(w, 200, `"status":"logged-in"`)
			return
		}
		// Fresh login: mint a new session cookie.
		fx.freshN++
		nv := fmt.Sprintf("sess-fresh-%d", fx.freshN)
		fx.state[nv] = &sessionState{price: "10.00"}
		w.Header().Set("Set-Cookie", "session="+nv+"; Path=/")
		fx.writeJSON(w, 200, fmt.Sprintf(`"status":"logged-in","session":%q`, nv))
		return
	}
	if cookie == "" {
		fx.writeJSON(w, 401, `"error":"login required"`)
		return
	}
	if fx.stale[cookie] {
		fx.writeJSON(w, 401, `"error":"session expired"`)
		return
	}
	st := fx.state[cookie]
	if st == nil {
		st = &sessionState{price: "10.00"}
		fx.state[cookie] = st
	}
	switch {
	case r.URL.Path == "/api/objects" && r.Method == "POST":
		st.created = true
		fx.objects["42"] = true
		fx.owner["42"] = cookie
		fx.writeJSON(w, 200, `"id":"42","status":"created"`)
	case r.URL.Path == "/api/objects/42/share" && r.Method == "POST":
		if !fx.objects["42"] {
			fx.writeJSON(w, 404, `"error":"no such object"`)
			return
		}
		if fx.enforce && !st.created {
			fx.writeJSON(w, 403, `"error":"complete create first"`)
			return
		}
		if fx.enforce && st.shared {
			fx.writeJSON(w, 409, `"error":"already shared"`)
			return
		}
		st.shared = true
		fx.writeJSON(w, 200, `"id":"42","shared":true`)
	case r.URL.Path == "/api/objects/42" && r.Method == "GET":
		if !fx.objects["42"] {
			fx.writeJSON(w, 404, `"error":"no such object"`)
			return
		}
		if fx.revoked["42"] && cookie != fx.owner["42"] {
			if fx.enforce {
				fx.writeJSON(w, 403, `"error":"share revoked"`)
				return
			}
		}
		if fx.enforce && !st.created {
			fx.writeJSON(w, 403, `"error":"not your object"`)
			return
		}
		fx.writeJSON(w, 200, `"id":"42","owner":"A","data":"secret-data-42"`)
	case r.URL.Path == "/api/objects/42" && r.Method == "DELETE":
		if fx.deleteReal {
			fx.objects["42"] = false
		}
		fx.writeJSON(w, 200, `"deleted":true`)
	case r.URL.Path == "/api/objects/42/revoke" && r.Method == "POST":
		fx.revoked["42"] = true
		fx.writeJSON(w, 200, `"revoked":true`)
	case r.URL.Path == "/api/checkout" && r.Method == "POST":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		price := fmt.Sprint(body["price"])
		switch fx.checkoutMode {
		case "reject":
			fx.writeJSON(w, 400, `"error":"price mismatch"`)
		case "echo":
			fx.writeJSON(w, 200, fmt.Sprintf(`"price":%q,"status":"ok"`, price))
		default: // accept
			st.price = price
			fx.writeJSON(w, 200, fmt.Sprintf(`"price":%q,"status":"ok"`, price))
		}
	case r.URL.Path == "/api/order" && r.Method == "GET":
		fx.writeJSON(w, 200, fmt.Sprintf(`"price":%q,"currency":"USD"`, st.price))
	default:
		fx.writeJSON(w, 404, `"error":"not found"`)
	}
}

// recReq builds one recorded request for the fixture
// traffic. bodyJSON is the parsed body (nil = empty).
func recReq(id string, ts time.Time, session, method, srvURL, path string, bodyJSON map[string]any, stateChanging, authRequired bool) *intercept.RecordedRequest {
	u, _ := url.Parse(srvURL)
	bodyRaw := ""
	kind := "empty"
	if bodyJSON != nil {
		kind = "json"
		b, _ := json.Marshal(bodyJSON)
		bodyRaw = string(b)
	}
	return &intercept.RecordedRequest{
		ID: id, Ts: ts, SessionID: session,
		Method: method, URL: srvURL + path,
		Host: u.Host, Path: path,
		Query: map[string][]string{}, Headers: map[string]string{"Content-Type": "application/json"},
		Cookies:  map[string]string{},
		BodyRaw:  bodyRaw,
		Body:     intercept.ParsedBody{Kind: kind, JSON: bodyJSON},
		AuthType: "cookie", StateChanging: stateChanging, AuthRequired: authRequired,
	}
}

// flowRequests returns the T1 traffic: login -> create ->
// share -> access, 1 minute apart, one session.
func flowRequests(srvURL string, base time.Time) []*intercept.RecordedRequest {
	return []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test:A", "POST", srvURL, "/api/login", map[string]any{"username": "alice"}, true, true),
		recReq("req-test-2", base.Add(time.Minute), "test:A", "POST", srvURL, "/api/objects", map[string]any{"name": "doc"}, true, true),
		recReq("req-test-3", base.Add(2*time.Minute), "test:A", "POST", srvURL, "/api/objects/42/share", nil, true, true),
		recReq("req-test-4", base.Add(3*time.Minute), "test:A", "GET", srvURL, "/api/objects/42", nil, false, true),
	}
}

// testSessionFile mirrors R2's helper: a session file for
// one account holding one live cookie value.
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

// writeSessionFile writes a session file at 0600 under
// <dir>/sessions/<account>.json.
func writeSessionFile(t *testing.T, dir, account, cookieValue string) string {
	t.Helper()
	sf := testSessionFile(account, cookieValue)
	data, err := json.Marshal(sf)
	if err != nil {
		t.Fatalf("marshal session file: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sessions"), 0o700); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}
	p := filepath.Join(dir, "sessions", account+".json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write session file: %v", err)
	}
	return p
}

// writeRunDir writes a minimal R1 run dir: requests.jsonl
// plus session files for A (sess-a) and B (sess-b).
func writeRunDir(t *testing.T, reqs []*intercept.RecordedRequest) string {
	t.Helper()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatalf("create requests.jsonl: %v", err)
	}
	for _, req := range reqs {
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		fmt.Fprintln(f, string(b))
	}
	_ = f.Close()
	writeSessionFile(t, dir, "A", "sess-a")
	writeSessionFile(t, dir, "B", "sess-b")
	return dir
}

// markMacro marks request IDs as the refresh macro in
// the run dir (the login request, replayable from disk —
// no secret fields, R-6 cookie/session path).
func markMacro(t *testing.T, dir string, ids ...string) {
	t.Helper()
	runID := filepath.Base(filepath.Clean(dir))
	if err := MarkRefreshMacro(dir, ids, runID); err != nil {
		t.Fatalf("MarkRefreshMacro: %v", err)
	}
}

// runEngine is the test helper for full Engine runs:
// approved, 1ms think-time, client scoped to 127.0.0.1.
func runEngine(t *testing.T, runDir string, approved bool) (*Summary, error) {
	t.Helper()
	eng := &Engine{
		Client: testClient(), RunDir: runDir,
		RunID:    filepath.Base(filepath.Clean(runDir)),
		Approved: approved, ThinkTimeMs: 1,
	}
	return eng.Run()
}

// runEngineWithFlows runs the engine with a --flows file
// (declared flows + payment_allow_list).
func runEngineWithFlows(t *testing.T, runDir string, approved bool, flowsFile string) (*Summary, error) {
	t.Helper()
	eng := &Engine{
		Client: testClient(), RunDir: runDir,
		RunID:    filepath.Base(filepath.Clean(runDir)),
		Approved: approved, ThinkTimeMs: 1,
		FlowsFilePath: flowsFile,
	}
	return eng.Run()
}

// writeCheckoutFlowsFile writes a --flows file declaring
// the checkout flow and authorising it for deviation
// testing via payment_allow_list (T11: a payment flow is
// learn-only unless named there).
func writeCheckoutFlowsFile(t *testing.T, dir string) string {
	t.Helper()
	data := []byte(`{"flows":[{"flow_id":"flow-checkout","steps":["req-test-1","req-test-2","req-test-3"]}],"payment_allow_list":["flow-checkout"]}`)
	p := filepath.Join(dir, "flows-declared.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write flows file: %v", err)
	}
	return p
}

func recordsOfKind(records []*TestRecord, kind string) []*TestRecord {
	var out []*TestRecord
	for _, rec := range records {
		if rec.Kind == kind {
			out = append(out, rec)
		}
	}
	return out
}

// readReplay reads replay/flow-<runID>.json back.
func readReplay(t *testing.T, dir, runID string) []*TestRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "replay", "flow-"+runID+".json"))
	if err != nil {
		t.Fatalf("read replay file: %v", err)
	}
	var records []*TestRecord
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatalf("parse replay file: %v", err)
	}
	return records
}

// verdicts returns the verdict of each record, for failure
// messages.
func verdicts(records []*TestRecord) []string {
	var out []string
	for _, rec := range records {
		out = append(out, rec.Verdict)
	}
	return out
}

// --- T1: flow learning ---

func TestLearnFlowLoginCreateShareAccess(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := flowRequests(fx.url(), base)
	flows := LearnFlows(reqs, nil)
	if len(flows) != 1 {
		t.Fatalf("LearnFlows = %d flows, want exactly 1", len(flows))
	}
	f := flows[0]
	if len(f.Steps) != 4 {
		t.Fatalf("flow has %d steps, want 4", len(f.Steps))
	}
	if f.LearnedFrom != "traffic" {
		t.Errorf("LearnedFrom = %q, want traffic", f.LearnedFrom)
	}
	if f.SessionLabel != "attributed" {
		t.Errorf("SessionLabel = %q, want attributed", f.SessionLabel)
	}
	// T1 headline: the created ID flows into the share
	// step (request-side derivation, PQ-2).
	share := f.Steps[2]
	found := false
	for _, pre := range share.Preconditions {
		if pre.SourceStep == "req-test-2" && pre.Kind == "id-flow" && pre.DerivedFrom == "request-side" {
			found = true
		}
		if pre.DerivedFrom != "request-side" {
			t.Errorf("precondition %v derived_from = %q, want request-side", pre, pre.DerivedFrom)
		}
	}
	if !found {
		t.Errorf("share step preconditions = %+v, want an id-flow precondition from req-test-2 (create)", share.Preconditions)
	}
	create := f.Steps[1]
	hasPost := false
	for _, post := range create.Postconditions {
		if post.Kind == "id-created" && post.Value == "42" {
			hasPost = true
		}
	}
	if !hasPost {
		t.Errorf("create step postconditions = %+v, want id-created 42", create.Postconditions)
	}
}

// --- T10: boundary rules (fake timestamps only) ---

func TestLearnFlowBoundaryGapSplits(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := flowRequests(fx.url(), base)
	// A 6-minute gap after the share step splits the flow.
	reqs[3].Ts = base.Add(8 * time.Minute)
	flows := LearnFlows(reqs, nil)
	if len(flows) != 2 {
		t.Fatalf("LearnFlows with 6-min gap = %d flows, want 2", len(flows))
	}
	if len(flows[0].Steps) != 3 || len(flows[1].Steps) != 1 {
		t.Errorf("split sizes = %d/%d, want 3/1", len(flows[0].Steps), len(flows[1].Steps))
	}
}

func TestLearnFlowBoundaryOneMinuteDoesNotSplit(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := flowRequests(fx.url(), base)
	flows := LearnFlows(reqs, nil)
	if len(flows) != 1 {
		t.Errorf("LearnFlows with 1-min gaps = %d flows, want 1", len(flows))
	}
}

func TestLearnFlowBoundaryPathFamilySplits(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := flowRequests(fx.url(), base)
	// A navigation to a new top-level path family splits.
	reqs[3].Path = "/account/profile"
	reqs[3].URL = fx.url() + "/account/profile"
	flows := LearnFlows(reqs, nil)
	if len(flows) != 2 {
		t.Fatalf("LearnFlows with family change = %d flows, want 2", len(flows))
	}
}

func TestLearnFlowBoundaryVersionPrefixIsFamily(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test:A", "GET", fx.url(), "/v1/objects/42", nil, false, true),
		recReq("req-test-2", base.Add(time.Minute), "test:A", "GET", fx.url(), "/v2/objects/42", nil, false, true),
	}
	flows := LearnFlows(reqs, nil)
	if len(flows) != 2 {
		t.Errorf("LearnFlows /v1 -> /v2 = %d flows, want 2 (version prefixes are families, PQ-3)", len(flows))
	}
}

func TestLearnFlowBoundaryQueryDoesNotSplit(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test:A", "GET", fx.url(), "/api/objects/42", nil, false, true),
		recReq("req-test-2", base.Add(time.Minute), "test:A", "GET", fx.url(), "/api/objects/42", nil, false, true),
	}
	reqs[1].Query = map[string][]string{"page": {"2"}}
	flows := LearnFlows(reqs, nil)
	if len(flows) != 1 {
		t.Errorf("LearnFlows with query change = %d flows, want 1 (query strings never create families, PQ-3)", len(flows))
	}
}

func TestLearnFlowBoundaryOperatorMarkerSplits(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := flowRequests(fx.url(), base)
	flows := LearnFlows(reqs, map[string]bool{"req-test-3": true})
	if len(flows) != 2 {
		t.Fatalf("LearnFlows with marker on req-test-3 = %d flows, want 2", len(flows))
	}
	if len(flows[0].Steps) != 2 || len(flows[1].Steps) != 2 {
		t.Errorf("marker split sizes = %d/%d, want 2/2", len(flows[0].Steps), len(flows[1].Steps))
	}
}

func TestFirstPathSegment(t *testing.T) {
	cases := map[string]string{
		"/checkout/confirm": "checkout",
		"/account/profile":  "account",
		"/v1/objects/42":    "v1",
		"/v2/objects/42":    "v2",
		"/":                 "",
		"":                  "",
	}
	for path, want := range cases {
		if got := FirstPathSegment(path); got != want {
			t.Errorf("FirstPathSegment(%q) = %q, want %q", path, got, want)
		}
	}
}

// --- T9: declared-flow precedence ---

func TestDeclaredFlowPrecedence(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := flowRequests(fx.url(), base)
	data := []byte(`{"flows":[{"flow_id":"declared-1","steps":["req-test-2","req-test-3"]}],"payment_allow_list":[]}`)
	ff, err := ParseFlowsFile(data)
	if err != nil {
		t.Fatalf("ParseFlowsFile: %v", err)
	}
	flows, err := BuildDeclaredFlows(reqs, ff.Flows)
	if err != nil {
		t.Fatalf("BuildDeclaredFlows: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("declared flows = %d, want 1", len(flows))
	}
	if flows[0].LearnedFrom != "declared" {
		t.Errorf("LearnedFrom = %q, want declared", flows[0].LearnedFrom)
	}
	if len(flows[0].Steps) != 2 || flows[0].Steps[0].RequestID != "req-test-2" {
		t.Errorf("declared flow steps = %+v, want [req-test-2 req-test-3]", flows[0].Steps)
	}
}

func TestDeclaredFlowUnknownRequestRejected(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := flowRequests(fx.url(), base)
	_, err := BuildDeclaredFlows(reqs, []DeclaredFlow{{FlowID: "bad", Steps: []string{"req-nope"}}})
	if err == nil {
		t.Errorf("BuildDeclaredFlows with an unknown request ID succeeded, want an error")
	}
}

// --- T13: unattributed / interleaved sessions ---

func TestLearnFlowUnattributedLabel(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := flowRequests(fx.url(), base)
	for _, req := range reqs {
		req.SessionID = "test" // no account suffix
	}
	flows := LearnFlows(reqs, nil)
	if len(flows) != 1 {
		t.Fatalf("LearnFlows unattributed = %d flows, want 1", len(flows))
	}
	if flows[0].SessionLabel != "unattributed" {
		t.Errorf("SessionLabel = %q, want unattributed", flows[0].SessionLabel)
	}
}

func TestLearnFlowMergedSuspectFlag(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	// Two objects of the same family interleaved with
	// another family's steps: A1 B1 A2 B2 on /api/objects
	// with /api/orders in between.
	reqs := []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test", "GET", fx.url(), "/api/objects/42", nil, false, true),
		recReq("req-test-2", base.Add(time.Minute), "test", "GET", fx.url(), "/api/orders/7", nil, false, true),
		recReq("req-test-3", base.Add(2*time.Minute), "test", "GET", fx.url(), "/api/objects/99", nil, false, true),
	}
	flows := LearnFlows(reqs, nil)
	if len(flows) != 1 {
		t.Fatalf("LearnFlows interleaved = %d flows, want 1", len(flows))
	}
	if !flows[0].MergedSuspect || flows[0].SessionLabel != "merged-suspect" {
		t.Errorf("MergedSuspect = %v label = %q, want true / merged-suspect", flows[0].MergedSuspect, flows[0].SessionLabel)
	}
}

// --- T16: no invented flows ---

func TestLearnFlowZeroRequestsZeroFlows(t *testing.T) {
	flows := LearnFlows(nil, nil)
	if len(flows) != 0 {
		t.Errorf("LearnFlows(nil) = %d flows, want 0 (no invented flows)", len(flows))
	}
}

func TestEngineZeroFlowsZeroTests(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatalf("create requests.jsonl: %v", err)
	}
	_ = f.Close()
	sum, err := runEngine(t, dir, true)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	if sum.FlowsTotal != 0 {
		t.Errorf("FlowsTotal = %d, want 0", sum.FlowsTotal)
	}
	if sum.DeviationTestsRun != 0 {
		t.Errorf("DeviationTestsRun = %d, want 0", sum.DeviationTestsRun)
	}
	flowsData, err := os.ReadFile(filepath.Join(dir, "flows.json"))
	if err != nil {
		t.Fatalf("read flows.json: %v", err)
	}
	if string(flowsData) != "[]" {
		t.Errorf("flows.json = %q, want []", string(flowsData))
	}
}

// --- T15: summary dedup + secret grep ---

func TestEngineSummaryDedupAndNoSecrets(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, flowRequests(fx.url(), base))
	sum, err := runEngine(t, dir, true)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	if sum.DedupRules["distinct candidates"] == "" {
		t.Errorf("summary has no dedup rule for distinct candidates")
	}
	if sum.DedupRules["distinct flows"] == "" {
		t.Errorf("summary has no dedup rule for distinct flows")
	}
	if len(sum.Exclusions) == 0 {
		t.Errorf("summary has no normalisation exclusions")
	}
	if sum.SecretHits != 0 {
		t.Errorf("SecretHits = %d, want 0", sum.SecretHits)
	}
	for _, p := range []string{"flows.json", "summary.json", "summary.md", "flow-candidates.md", filepath.Join("replay", "flow-"+sum.RunID+".json")} {
		b, err := os.ReadFile(filepath.Join(dir, p))
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if core.LooksLikeSecret(string(b)) {
			t.Errorf("%s trips LooksLikeSecret", p)
		}
	}
	md, err := os.ReadFile(filepath.Join(dir, "summary.md"))
	if err != nil {
		t.Fatalf("read summary.md: %v", err)
	}
	if !strings.Contains(string(md), "Dedup rules") {
		t.Errorf("summary.md has no Dedup rules section")
	}
	// Distinct candidates must never exceed the tests run.
	if sum.DistinctCandidates > sum.DeviationTestsRun {
		t.Errorf("DistinctCandidates %d > DeviationTestsRun %d", sum.DistinctCandidates, sum.DeviationTestsRun)
	}
}

// --- flows.json round-trip ---

func TestWriteLoadFlowsJSON(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	flows := LearnFlows(flowRequests(fx.url(), base), nil)
	dir := t.TempDir()
	p := filepath.Join(dir, "flows.json")
	if err := WriteFlowsJSON(p, flows); err != nil {
		t.Fatalf("WriteFlowsJSON: %v", err)
	}
	back, err := LoadFlowsJSON(p)
	if err != nil {
		t.Fatalf("LoadFlowsJSON: %v", err)
	}
	if len(back) != 1 || len(back[0].Steps) != 4 {
		t.Errorf("round-trip flows = %d steps in first flow, want 1 flow / 4 steps", len(back[0].Steps))
	}
}
