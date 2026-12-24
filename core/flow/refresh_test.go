package flow

// refresh_test.go — refresh macro tests (T6, T14, R-6).
//
// T6: stale session + marked macro -> one refresh + one
// retry, then stop; no macro marked -> no refresh,
// stale-session verdict (R1 policy preserved).
//
// The exact once/retry counts are asserted at the runner
// level (sendStep), where the first send is stale by
// construction. At the engine level the stale flow is a
// create->share flow whose login request lives in a
// DIFFERENT recorded session (so no baseline login
// reactivates the stale session first): with the macro the
// skip record is skipped-ok, without it stale-session.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"shikari/core/authz"
	"shikari/core/intercept"
)

// staleRequests returns a 2-step flow whose session is
// stale: login -> read, with the session file holding
// sess-stale.
func staleRequests(srvURL string, base time.Time) []*intercept.RecordedRequest {
	return []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test:A", "POST", srvURL, "/api/login", map[string]any{"username": "alice"}, true, true),
		recReq("req-test-2", base.Add(time.Minute), "test:A", "GET", srvURL, "/api/objects/42", nil, false, true),
	}
}

// staleFlowRunDir builds the engine-level T6 run dir: the
// tested flow is create->share in session test:A (no login
// step — the login request lives in session test:B, a
// 1-step flow with no deviation tests), and account A's
// session file holds the stale cookie.
func staleFlowRunDir(t *testing.T, fx *flowFixture, base time.Time) string {
	t.Helper()
	dir := t.TempDir()
	reqs := []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test:B", "POST", fx.url(), "/api/login", map[string]any{"username": "alice"}, true, true),
		recReq("req-test-2", base.Add(time.Hour), "test:A", "POST", fx.url(), "/api/objects", map[string]any{"name": "doc"}, true, true),
		recReq("req-test-3", base.Add(time.Hour+time.Minute), "test:A", "POST", fx.url(), "/api/objects/42/share", nil, true, true),
	}
	f, err := os.Create(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatalf("create requests.jsonl: %v", err)
	}
	for _, req := range reqs {
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		_, _ = f.WriteString(string(b) + "\n")
	}
	_ = f.Close()
	writeSessionFile(t, dir, "A", "sess-stale")
	writeSessionFile(t, dir, "B", "sess-b")
	return dir
}

// --- T6, runner level: exact counts ---

func TestRefreshSendStepMacroOnceThenStop(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := staleRequests(fx.url(), base)
	r := &runner{
		e:      &Engine{Approved: true},
		sender: &Sender{Client: testClient(), Approved: true, ThinkTime: time.Millisecond},
		byID:   ByID(reqs),
		macro:  &RefreshMacro{RequestIDs: []string{"req-test-1"}},
		fr:     &flowRefresh{},
	}
	staleSF := testSessionFile("A", "sess-stale")
	res, refreshed := r.sendStep(reqs[1], &staleSF, "test")
	// The retry is no longer a dead session: the macro
	// revived it. The enforcing fixture answers 403 (the
	// reactivated session never created the object) — an
	// enforcement decision, not staleness. The 403 still
	// carries Stale=true under R1's raw predicate (any 401
	// or 403), so staleness is NOT asserted here; the proof
	// is the macro/login counts below and fr.refreshes == 1.
	if res.Status != 403 {
		t.Fatalf("sendStep after macro retry status = %d, want 403 (enforced, session alive)", res.Status)
	}
	if !refreshed {
		t.Errorf("sendStep refreshed = false, want true (macro ran)")
	}
	if n := fx.hitCount("/api/login"); n != 1 {
		t.Errorf("login hit %d time(s), want exactly 1 (macro once per flow)", n)
	}
	if n := fx.hitCount("/api/objects/42"); n != 2 {
		t.Errorf("read hit %d time(s), want 2 (original + exactly one retry)", n)
	}
	if r.fr.refreshes != 1 || r.fr.retries != 1 {
		t.Errorf("refreshes/retries = %d/%d, want 1/1", r.fr.refreshes, r.fr.retries)
	}
	// A second send with the same per-flow state runs no
	// second macro: the session is alive now (the 403 is
	// the fixture's enforcement, not staleness — it still
	// carries Stale=true under R1's raw predicate).
	res2, _ := r.sendStep(reqs[1], &staleSF, "test")
	if res2.Status != 403 {
		t.Errorf("second sendStep status = %d, want 403", res2.Status)
	}
	if n := fx.hitCount("/api/login"); n != 1 {
		t.Errorf("login hit %d time(s) after a healthy send, want still 1", n)
	}
}

func TestRefreshSendStepStopsAfterFailedRetry(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	fx.reactivate = false // the login cannot revive the session
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := staleRequests(fx.url(), base)
	r := &runner{
		e:      &Engine{Approved: true},
		sender: &Sender{Client: testClient(), Approved: true, ThinkTime: time.Millisecond},
		byID:   ByID(reqs),
		macro:  &RefreshMacro{RequestIDs: []string{"req-test-1"}},
		fr:     &flowRefresh{},
	}
	sessionA := testSessionFile("A", "sess-stale")
	res, _ := r.sendStep(reqs[1], &sessionA, "test")
	if res.Status != 401 || !res.Stale {
		t.Fatalf("sendStep after failed retry status = %d stale = %v, want 401 stale", res.Status, res.Stale)
	}
	if n := fx.hitCount("/api/login"); n != 1 {
		t.Errorf("login hit %d time(s), want exactly 1 (macro once, then stop)", n)
	}
	if n := fx.hitCount("/api/objects/42"); n != 2 {
		t.Errorf("read hit %d time(s), want 2 (original + exactly one retry)", n)
	}
	// A further send in the same flow runs NO second macro.
	_, _ = r.sendStep(reqs[1], &sessionA, "test")
	if n := fx.hitCount("/api/login"); n != 1 {
		t.Errorf("login hit %d time(s) after a second stale send, want still 1 (macro once per flow)", n)
	}
	if n := fx.hitCount("/api/objects/42"); n != 3 {
		t.Errorf("read hit %d time(s), want 3 (no second retry)", n)
	}
}

func TestRefreshSendStepNoMacroNoRefresh(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := staleRequests(fx.url(), base)
	r := &runner{
		e:      &Engine{Approved: true},
		sender: &Sender{Client: testClient(), Approved: true, ThinkTime: time.Millisecond},
		byID:   ByID(reqs),
		macro:  nil,
		fr:     &flowRefresh{},
	}
	sessionA := testSessionFile("A", "sess-stale")
	res, refreshed := r.sendStep(reqs[1], &sessionA, "test")
	if refreshed {
		t.Errorf("sendStep refreshed = true with no macro, want false")
	}
	if res.Status != 401 || !res.Stale {
		t.Errorf("sendStep status = %d stale = %v, want 401 stale", res.Status, res.Stale)
	}
	if n := fx.hitCount("/api/login"); n != 0 {
		t.Errorf("login hit %d time(s) with no macro, want 0", n)
	}
	if n := fx.hitCount("/api/objects/42"); n != 1 {
		t.Errorf("read hit %d time(s) with no macro, want 1 (no retry)", n)
	}
}

// --- T6, engine level ---

func TestRefreshMacroRevivesStaleFlow(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := staleFlowRunDir(t, fx, base)
	markMacro(t, dir, "req-test-1")
	sum, err := runEngine(t, dir, true)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	skips := recordsOfKind(readReplay(t, dir, sum.RunID), "skip")
	if len(skips) != 1 {
		t.Fatalf("skip records = %d, want 1 (the create->share flow)", len(skips))
	}
	if skips[0].Verdict != "skipped-ok" {
		t.Errorf("skip verdict with macro = %q, want skipped-ok (macro revived the stale session, then the fresh session enforced the precondition)", skips[0].Verdict)
	}
	if n := fx.hitCount("/api/login"); n == 0 {
		t.Errorf("login never hit: the macro never ran")
	}
}

func TestRefreshNoMacroStaleSession(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := staleFlowRunDir(t, fx, base)
	sum, err := runEngine(t, dir, true)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	skips := recordsOfKind(readReplay(t, dir, sum.RunID), "skip")
	if len(skips) != 1 {
		t.Fatalf("skip records = %d, want 1", len(skips))
	}
	if skips[0].Verdict != "stale-session" {
		t.Errorf("skip verdict without macro = %q, want stale-session (R1 policy preserved)", skips[0].Verdict)
	}
	if n := fx.hitCount("/api/login"); n != 0 {
		t.Errorf("login hit %d time(s) with no macro, want 0", n)
	}
}

// TestRefreshMacroRedactedSecret: a macro step carrying a
// redacted secret field is macro-unreplayable — recorded,
// never attempted (R-6 ruling).
func TestRefreshMacroRedactedSecret(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := staleRequests(fx.url(), base)
	// The recorded login carries a redacted password.
	reqs[0].Body.JSON["password"] = "[REDACTED:password]"
	reqs[0].BodyRaw = `{"username":"alice","password":"[REDACTED:password]"}`
	if !HasRedactedSecret(reqs[0]) {
		t.Fatalf("HasRedactedSecret = false for a redacted password field")
	}
	dir := writeRunDir(t, reqs)
	// Replace the A session with the stale one.
	writeSessionFile(t, dir, "A", "sess-stale")
	markMacro(t, dir, "req-test-1")
	sender := &Sender{Client: testClient(), Approved: true, ThinkTime: time.Millisecond}
	macro, err := LoadRefreshMacro(dir)
	if err != nil || macro == nil {
		t.Fatalf("LoadRefreshMacro: %v / %v", macro, err)
	}
	_, ok, reason := RunMacro(sender, macro, ByID(reqs), testSessionFile("A", "sess-stale"))
	if ok {
		t.Errorf("RunMacro succeeded with a redacted secret, want refusal")
	}
	if reason != "macro-unreplayable: redacted-credentials" {
		t.Errorf("RunMacro reason = %q, want macro-unreplayable: redacted-credentials", reason)
	}
	if n := fx.hitCount("/api/login"); n != 0 {
		t.Errorf("login hit %d time(s) for an unreplayable macro, want 0 (never attempted)", n)
	}
}

// TestRefreshMacroCapturesSetCookie: a macro run with no
// session builds a session from the login response's
// Set-Cookie (fresh login path). The fixture is
// non-enforcing so the fresh session may read the
// pre-seeded object.
func TestRefreshMacroCapturesSetCookie(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	reqs := staleRequests(fx.url(), base)
	dir := writeRunDir(t, reqs)
	markMacro(t, dir, "req-test-1")
	sender := &Sender{Client: testClient(), Approved: true, ThinkTime: time.Millisecond}
	macro, _ := LoadRefreshMacro(dir)
	sf, ok, reason := RunMacro(sender, macro, ByID(reqs), nil)
	if !ok {
		t.Fatalf("RunMacro with no session failed: %s", reason)
	}
	if sf == nil {
		t.Fatalf("RunMacro returned a nil session")
	}
	cookies, _ := authz.SessionHeaders(sf, "127.0.0.1")
	if cookies["session"] == "" {
		t.Errorf("macro session has no session cookie (Set-Cookie not captured)")
	}
	// The captured session works for a follow-up send.
	res := sender.Send(reqs[1], sf, "test")
	if res.Status != 200 {
		t.Errorf("send with macro-captured session status = %d, want 200", res.Status)
	}
}

// TestMarkRefreshRejectsForeignRunIDs: IDs from another run
// are rejected, not silently accepted (PQ-5).
func TestMarkRefreshRejectsForeignRunIDs(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, flowRequests(fx.url(), base))
	runID := filepath.Base(filepath.Clean(dir))
	if err := MarkRefreshMacro(dir, []string{"req-other-run-9"}, runID); err == nil {
		t.Errorf("MarkRefreshMacro accepted a foreign-run request ID, want rejection")
	}
	if err := MarkRefreshMacro(dir, []string{}, runID); err == nil {
		t.Errorf("MarkRefreshMacro accepted an empty ID list, want rejection")
	}
}

// TestMarkRefreshRoundTrip: marking then loading returns
// the same IDs and run.
func TestMarkRefreshRoundTrip(t *testing.T) {
	fx := newFlowFixture(t, true, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, flowRequests(fx.url(), base))
	markMacro(t, dir, "req-test-1", "req-test-2")
	macro, err := LoadRefreshMacro(dir)
	if err != nil || macro == nil {
		t.Fatalf("LoadRefreshMacro: %v / %v", macro, err)
	}
	if len(macro.RequestIDs) != 2 || macro.RequestIDs[0] != "req-test-1" {
		t.Errorf("macro RequestIDs = %v, want [req-test-1 req-test-2]", macro.RequestIDs)
	}
}

// TestLoadRefreshMacroAbsent: no file means no macro (nil,
// nil) — never an error.
func TestLoadRefreshMacroAbsent(t *testing.T) {
	dir := t.TempDir()
	macro, err := LoadRefreshMacro(dir)
	if err != nil {
		t.Fatalf("LoadRefreshMacro on an empty dir: %v", err)
	}
	if macro != nil {
		t.Errorf("LoadRefreshMacro = %+v, want nil (no macro marked)", macro)
	}
}

// --- T14: session-file permission refusal (R2's test,
// re-asserted at the R3 boundary). Windows trap: the
// assertion carries the runtime.GOOS != "windows" gate —
// Windows Go reports 0666 for a 0600 write (R1 fixround
// precedent).
func TestSessionFilePermissionsAtR3Boundary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("0600 permission semantics do not exist on Windows (Go reports 0666)")
	}
	dir := t.TempDir()
	sf := testSessionFile("A", "sess-a")
	data, _ := json.Marshal(sf)
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, data, 0o644); err != nil {
		t.Fatalf("write 0644 session file: %v", err)
	}
	if _, err := authz.LoadSessionFile(bad); err == nil {
		t.Errorf("LoadSessionFile accepted a 0644 session file, want refusal")
	}
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, data, 0o600); err != nil {
		t.Fatalf("write 0600 session file: %v", err)
	}
	if _, err := authz.LoadSessionFile(good); err != nil {
		t.Errorf("LoadSessionFile refused a 0600 session file: %v", err)
	}
}
