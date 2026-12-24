package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"shikari/core"
	"shikari/core/intercept"
)

// versionDiffFixture serves /api/v1/users/1 and /api/v2/users/1 with
// independently configurable bodies, statuses, and ownership
// enforcement. The session cookie "session" carries "sess-a" (user
// A) or "sess-b" (user B). With enforceV1 the v1 handler returns 403
// to a cross-account read; v2 never enforces, which is the authz-drop
// shape.
type versionDiffFixture struct {
	srv       *httptest.Server
	mu        sync.Mutex
	v1Body    string
	v2Body    string
	v1Status  int
	v2Status  int
	enforceV1 bool
}

func newVersionDiffFixture(t *testing.T) *versionDiffFixture {
	t.Helper()
	fx := &versionDiffFixture{
		v1Body:   `{"id":1,"name":"alice","email":"alice@example.com"}`,
		v2Body:   `{"id":1,"name":"alice"}`,
		v1Status: http.StatusOK,
		v2Status: http.StatusOK,
	}
	fx.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.mu.Lock()
		body, status, enforce := fx.v1Body, fx.v1Status, fx.enforceV1
		if strings.HasPrefix(r.URL.Path, "/api/v2/") {
			body, status, enforce = fx.v2Body, fx.v2Status, false
		} else if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			fx.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		owner := ""
		if c, err := r.Cookie("session"); err == nil {
			switch c.Value {
			case "sess-a":
				owner = "A"
			case "sess-b":
				owner = "B"
			}
		}
		fx.mu.Unlock()
		if enforce && owner == "B" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(fx.srv.Close)
	return fx
}

func (fx *versionDiffFixture) host() string {
	return strings.TrimPrefix(fx.srv.URL, "http://")
}

func (fx *versionDiffFixture) rec(version string) *intercept.RecordedRequest {
	return &intercept.RecordedRequest{
		ID: "req-" + version, Method: "GET", URL: fx.srv.URL + "/api/" + version + "/users/1",
		Host: fx.host(), Path: "/api/" + version + "/users/1",
		Headers: map[string]string{"Content-Type": "application/json"},
	}
}

func (fx *versionDiffFixture) setBodies(v1, v2 string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.v1Body, fx.v2Body = v1, v2
}

func (fx *versionDiffFixture) setStatuses(v1, v2 int) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.v1Status, fx.v2Status = v1, v2
}

func versionDiffEngine(t *testing.T, runDir string, sessionA, sessionB string) *Engine {
	t.Helper()
	outDir := t.TempDir()
	return New(Options{
		RunDir: runDir, OutDir: outDir,
		Scope:    &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}},
		Client:   apiTestClient(),
		SessionA: sessionA, SessionB: sessionB,
	})
}

// writeSessionFile writes a 0600 R1 session file for one account:
// the LoadSessionFile permission check refuses anything else on
// non-Windows systems.
func writeSessionFile(t *testing.T, runDir, account, cookie string) {
	t.Helper()
	sf := map[string]any{
		"account": account, "session_id": "sess-" + account,
		"captured_at": "2026-12-01T00:00:00Z", "source": "test",
		"hosts": map[string]any{
			"127.0.0.1": map[string]any{
				"cookies": map[string]string{"session": cookie},
			},
		},
	}
	data, err := json.Marshal(sf)
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}
	dir := filepath.Join(runDir, "sessions")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, account+".json"), data, 0o600); err != nil {
		t.Fatalf("write session file: %v", err)
	}
}

func versionFinding(e *Engine, verdict string) *Finding {
	for i := range e.findings {
		if e.findings[i].Kind == "version-diff" && e.findings[i].Verdict == verdict {
			return &e.findings[i]
		}
	}
	return nil
}

func versionRows(t *testing.T, e *Engine) []map[string]any {
	t.Helper()
	return readJSONL(t, filepath.Join(e.opts.OutDir, "api", "version-diff.jsonl"))
}

func TestVersionDiffNamesRemovedField(t *testing.T) {
	fx := newVersionDiffFixture(t)
	e := versionDiffEngine(t, t.TempDir(), "", "")
	if err := armVersionDiff(e, []*intercept.RecordedRequest{fx.rec("v1"), fx.rec("v2")}); err != nil {
		t.Fatalf("armVersionDiff: %v", err)
	}
	f := versionFinding(e, "differs")
	if f == nil {
		t.Fatalf("expected differs, findings: %+v", e.findings)
	}
	if !strings.Contains(f.Field, "email") {
		t.Fatalf("diff must name the removed field email, field = %q, detail = %q", f.Field, f.Detail)
	}
	rows := versionRows(t, e)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	removed, _ := rows[0]["removed_fields"].([]any)
	if len(removed) != 1 || removed[0] != "email" {
		t.Fatalf("removed_fields = %v, want [email]", removed)
	}
	if rows[0]["authz"] != "unmeasured" {
		t.Fatalf("authz = %v, want unmeasured without sessions", rows[0]["authz"])
	}
	if _, hasBody := rows[0]["body"]; hasBody {
		t.Fatalf("jsonl row carries a raw body: %v", rows[0])
	}
}

func TestVersionDiffIdentical(t *testing.T) {
	fx := newVersionDiffFixture(t)
	fx.setBodies(`{"id":1,"name":"alice","email":"alice@example.com"}`, `{"id":1,"name":"alice","email":"alice@example.com"}`)
	e := versionDiffEngine(t, t.TempDir(), "", "")
	if err := armVersionDiff(e, []*intercept.RecordedRequest{fx.rec("v1"), fx.rec("v2")}); err != nil {
		t.Fatalf("armVersionDiff: %v", err)
	}
	if f := versionFinding(e, "same"); f == nil {
		t.Fatalf("expected same, findings: %+v", e.findings)
	}
	if f := versionFinding(e, "differs"); f != nil {
		t.Fatalf("identical pair must not differ: %+v", f)
	}
	rows := versionRows(t, e)
	if len(rows) != 1 || rows[0]["verdict"] != "same" {
		t.Fatalf("expected one same row, got: %v", rows)
	}
}

func TestVersionDiffStatusChange(t *testing.T) {
	fx := newVersionDiffFixture(t)
	fx.setStatuses(http.StatusOK, http.StatusNotFound)
	e := versionDiffEngine(t, t.TempDir(), "", "")
	if err := armVersionDiff(e, []*intercept.RecordedRequest{fx.rec("v1"), fx.rec("v2")}); err != nil {
		t.Fatalf("armVersionDiff: %v", err)
	}
	f := versionFinding(e, "differs")
	if f == nil {
		t.Fatalf("expected differs on status change, findings: %+v", e.findings)
	}
	if !strings.Contains(f.Detail, "status changed 200 -> 404") {
		t.Fatalf("detail must name the status change, detail = %q", f.Detail)
	}
	rows := versionRows(t, e)
	if len(rows) != 1 || rows[0]["status_changed"] != true {
		t.Fatalf("expected status_changed row, got: %v", rows)
	}
}

func TestVersionDiffAuthzDrop(t *testing.T) {
	fx := newVersionDiffFixture(t)
	fx.mu.Lock()
	fx.enforceV1 = true
	fx.v2Body = `{"id":1,"name":"alice","email":"alice@example.com"}`
	fx.mu.Unlock()
	runDir := t.TempDir()
	writeSessionFile(t, runDir, "a", "sess-a")
	writeSessionFile(t, runDir, "b", "sess-b")
	e := versionDiffEngine(t, runDir, filepath.Join(runDir, "sessions", "a.json"), filepath.Join(runDir, "sessions", "b.json"))
	if err := armVersionDiff(e, []*intercept.RecordedRequest{fx.rec("v1"), fx.rec("v2")}); err != nil {
		t.Fatalf("armVersionDiff: %v", err)
	}
	// v1 enforces ownership (B gets 403), v2 serves A's object to B:
	// an authz drop, hence candidate.
	f := versionFinding(e, "candidate")
	if f == nil {
		t.Fatalf("expected candidate on authz drop, findings: %+v", e.findings)
	}
	if !strings.Contains(f.Detail, "authz drop") {
		t.Fatalf("detail must name the authz drop, detail = %q", f.Detail)
	}
	rows := versionRows(t, e)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	if rows[0]["authz"] != "measured" || rows[0]["authz_v1"] != "enforced" || rows[0]["authz_v2"] != "bypassed" {
		t.Fatalf("authz columns wrong: %v", rows[0])
	}
}

// TestVersionDiffAuthzUnmeasured: without two sessions the authz
// comparison cannot run, so it is recorded as unmeasured and no
// authz-drop candidate is claimed, even though v1 enforces and v2
// does not.
func TestVersionDiffAuthzUnmeasured(t *testing.T) {
	fx := newVersionDiffFixture(t)
	fx.mu.Lock()
	fx.enforceV1 = true
	fx.v2Body = `{"id":1,"name":"alice","email":"alice@example.com"}`
	fx.mu.Unlock()
	runDir := t.TempDir()
	e := versionDiffEngine(t, runDir, "", "")
	if err := armVersionDiff(e, []*intercept.RecordedRequest{fx.rec("v1"), fx.rec("v2")}); err != nil {
		t.Fatalf("armVersionDiff: %v", err)
	}
	if f := versionFinding(e, "candidate"); f != nil {
		t.Fatalf("no candidate without sessions: %+v", f)
	}
	rows := versionRows(t, e)
	if len(rows) != 1 || rows[0]["authz"] != "unmeasured" {
		t.Fatalf("expected unmeasured authz, got: %v", rows)
	}
}

func TestVersionDiffNoPair(t *testing.T) {
	fx := newVersionDiffFixture(t)
	e := versionDiffEngine(t, t.TempDir(), "", "")
	if err := armVersionDiff(e, []*intercept.RecordedRequest{fx.rec("v1")}); err != nil {
		t.Fatalf("armVersionDiff: %v", err)
	}
	if len(e.findings) != 0 {
		t.Fatalf("v1-only traffic must yield no findings, got: %+v", e.findings)
	}
	if _, err := os.Stat(filepath.Join(e.opts.OutDir, "api", "version-diff.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("no pair means no version-diff.jsonl rows expected")
	}
}
