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

func apiTestClient() *core.Client {
	return core.NewClient(&core.Scope{
		Target:          "127.0.0.1",
		RateLimitPerSec: 100,
		AllowedMethods:  []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
	})
}

// massAssignFixture is a /api/users/1 user object with three modes:
//
//	bind:      PATCH merges unknown fields into stored state.
//	allowlist: PATCH drops unknown fields (allow-list).
//	echo:      PATCH echoes the merged body in its response but does
//	           not persist anything.
//
// The GET body never carries "role" (or any built-in field) until a
// bind-mode PATCH persists one, which is the classic mass-assignment
// shape: the field is server-side, never UI-exposed. The id is a
// JSON number, so every comparison runs through the float64 path.
type massAssignFixture struct {
	srv        *httptest.Server
	mu         sync.Mutex
	mode       string // bind | allowlist | echo
	state      map[string]any
	patchCount int
	getCount   int
}

func newMassAssignFixture(t *testing.T, mode string) *massAssignFixture {
	t.Helper()
	fx := &massAssignFixture{mode: mode}
	fx.resetLocked()
	fx.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.mu.Lock()
		defer fx.mu.Unlock()
		if r.URL.Path != "/api/users/1" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case "GET":
			fx.getCount++
			_ = json.NewEncoder(w).Encode(fx.state)
		case "PATCH":
			fx.patchCount++
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch fx.mode {
			case "bind":
				for k, v := range body {
					fx.state[k] = v
				}
				_ = json.NewEncoder(w).Encode(fx.state)
			case "allowlist":
				// Only known fields survive; unknown fields are dropped.
				for k, v := range body {
					if k == "id" || k == "name" {
						fx.state[k] = v
					}
				}
				_ = json.NewEncoder(w).Encode(fx.state)
			case "echo":
				// Echoes the merged view but persists nothing.
				echo := make(map[string]any, len(fx.state)+len(body))
				for k, v := range fx.state {
					echo[k] = v
				}
				for k, v := range body {
					echo[k] = v
				}
				_ = json.NewEncoder(w).Encode(echo)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(fx.srv.Close)
	return fx
}

func (fx *massAssignFixture) resetLocked() {
	fx.state = map[string]any{"id": float64(1), "name": "alice"}
}

func (fx *massAssignFixture) reset() {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.resetLocked()
}

func (fx *massAssignFixture) setMode(mode string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.mode = mode
}

func (fx *massAssignFixture) counts() (patches, gets int) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.patchCount, fx.getCount
}

func (fx *massAssignFixture) host() string {
	return strings.TrimPrefix(fx.srv.URL, "http://")
}

func (fx *massAssignFixture) getRec() *intercept.RecordedRequest {
	return &intercept.RecordedRequest{
		ID: "req-1", Method: "GET", URL: fx.srv.URL + "/api/users/1",
		Host: fx.host(), Path: "/api/users/1",
		Headers: map[string]string{"Content-Type": "application/json"},
	}
}

func massAssignEngine(t *testing.T, approved bool) *Engine {
	t.Helper()
	dir := t.TempDir()
	return New(Options{
		RunDir: dir, OutDir: dir,
		Scope:    &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}},
		Client:   apiTestClient(),
		Approved: approved,
	})
}

func findingFor(e *Engine, field, verdict string) *Finding {
	for i := range e.findings {
		if e.findings[i].Kind == "mass-assignment" && e.findings[i].Field == field && e.findings[i].Verdict == verdict {
			return &e.findings[i]
		}
	}
	return nil
}

func TestMassAssignCandidate(t *testing.T) {
	fx := newMassAssignFixture(t, "bind")
	e := massAssignEngine(t, true)
	if err := armMassAssign(e, []*intercept.RecordedRequest{fx.getRec()}); err != nil {
		t.Fatalf("armMassAssign: %v", err)
	}
	// The role field is bound and the follow-up GET (numeric id 1,
	// float64 path) shows role admin: candidate.
	if f := findingFor(e, "role", "candidate"); f == nil {
		t.Fatalf("expected role candidate, findings: %+v", e.findings)
	} else if f.Endpoint != "PATCH /api/users/1" || f.EvidenceRef != "api/mass-assign.jsonl" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	// Every built-in extra field binds in this fixture, so each is
	// a candidate; count distinct candidate fields, not rows.
	candidates := map[string]bool{}
	for _, f := range e.findings {
		if f.Kind == "mass-assignment" && f.Verdict == "candidate" {
			candidates[f.Field] = true
		}
	}
	if len(candidates) != len(builtinMassAssignFields) {
		t.Fatalf("distinct candidate fields = %d, want %d: %v", len(candidates), len(builtinMassAssignFields), candidates)
	}
	rows := readJSONL(t, filepath.Join(e.opts.OutDir, "api", "mass-assign.jsonl"))
	roleRows := 0
	for _, r := range rows {
		if r["field"] == "role" {
			roleRows++
			if r["verdict"] != "candidate" || r["persisted"] != true {
				t.Fatalf("role jsonl row: %v", r)
			}
			if r["field_source"] != "builtin" {
				t.Fatalf("role field_source = %v, want builtin", r["field_source"])
			}
		}
		// No raw bodies in the output: no row may carry a body.
		if _, hasBody := r["body"]; hasBody {
			t.Fatalf("jsonl row carries a raw body: %v", r)
		}
	}
	if roleRows != 1 {
		t.Fatalf("role jsonl rows = %d, want 1", roleRows)
	}
}

func TestMassAssignAllowList(t *testing.T) {
	fx := newMassAssignFixture(t, "allowlist")
	e := massAssignEngine(t, true)
	if err := armMassAssign(e, []*intercept.RecordedRequest{fx.getRec()}); err != nil {
		t.Fatalf("armMassAssign: %v", err)
	}
	if f := findingFor(e, "role", "candidate"); f != nil {
		t.Fatalf("allow-list fixture must not yield a candidate: %+v", f)
	}
	if f := findingFor(e, "role", "enforced"); f == nil {
		t.Fatalf("expected role enforced, findings: %+v", e.findings)
	}
}

func TestMassAssignEchoOnly(t *testing.T) {
	fx := newMassAssignFixture(t, "echo")
	e := massAssignEngine(t, true)
	if err := armMassAssign(e, []*intercept.RecordedRequest{fx.getRec()}); err != nil {
		t.Fatalf("armMassAssign: %v", err)
	}
	// Echoed in the mutation response, absent from the follow-up
	// GET: needs-review, never a candidate.
	if f := findingFor(e, "role", "candidate"); f != nil {
		t.Fatalf("echo-only fixture must not yield a candidate: %+v", f)
	}
	if f := findingFor(e, "role", "needs-review"); f == nil {
		t.Fatalf("expected role needs-review, findings: %+v", e.findings)
	}
}

func TestMassAssignRefusedWithoutApprove(t *testing.T) {
	fx := newMassAssignFixture(t, "bind")
	e := massAssignEngine(t, false)
	if err := armMassAssign(e, []*intercept.RecordedRequest{fx.getRec()}); err != nil {
		t.Fatalf("armMassAssign: %v", err)
	}
	patches, _ := fx.counts()
	if patches != 0 {
		t.Fatalf("mutations sent without --approve: %d PATCH requests", patches)
	}
	if len(e.findings) != 0 {
		t.Fatalf("no findings without --approve, got: %+v", e.findings)
	}
	rows := readJSONL(t, filepath.Join(e.opts.OutDir, "api", "mass-assign.jsonl"))
	if len(rows) != 1 || rows[0]["verdict"] != "refused" {
		t.Fatalf("expected one refused row, got: %v", rows)
	}
}

// TestMassAssignNegativeControl is the DESIGN section 8.7 negative
// control: adding an allow-list to the vulnerable fixture makes the
// candidate disappear; removing it brings the candidate back.
// Fixture state is reset between runs so the baseline object is the
// same each time (a persisted role would otherwise stop being an
// extra field, which would mask the control).
func TestMassAssignNegativeControl(t *testing.T) {
	fx := newMassAssignFixture(t, "bind")

	// Phase 1: vulnerable fixture -> candidate.
	e1 := massAssignEngine(t, true)
	if err := armMassAssign(e1, []*intercept.RecordedRequest{fx.getRec()}); err != nil {
		t.Fatalf("phase 1 armMassAssign: %v", err)
	}
	if findingFor(e1, "role", "candidate") == nil {
		t.Fatalf("phase 1: expected role candidate, findings: %+v", e1.findings)
	}

	// Phase 2: allow-list added -> candidate disappears.
	fx.reset()
	fx.setMode("allowlist")
	e2 := massAssignEngine(t, true)
	if err := armMassAssign(e2, []*intercept.RecordedRequest{fx.getRec()}); err != nil {
		t.Fatalf("phase 2 armMassAssign: %v", err)
	}
	if findingFor(e2, "role", "candidate") != nil {
		t.Fatalf("phase 2: candidate must disappear with allow-list, findings: %+v", e2.findings)
	}
	if findingFor(e2, "role", "enforced") == nil {
		t.Fatalf("phase 2: expected role enforced, findings: %+v", e2.findings)
	}

	// Phase 3: allow-list reverted -> candidate returns.
	fx.reset()
	fx.setMode("bind")
	e3 := massAssignEngine(t, true)
	if err := armMassAssign(e3, []*intercept.RecordedRequest{fx.getRec()}); err != nil {
		t.Fatalf("phase 3 armMassAssign: %v", err)
	}
	if findingFor(e3, "role", "candidate") == nil {
		t.Fatalf("phase 3: expected role candidate after revert, findings: %+v", e3.findings)
	}
}

func TestMassAssignRunLevel(t *testing.T) {
	fx := newMassAssignFixture(t, "bind")
	dir := t.TempDir()
	rec := fx.getRec()
	line, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal rec: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), append(line, '\n'), 0o644); err != nil {
		t.Fatalf("write requests.jsonl: %v", err)
	}
	e := New(Options{
		RunDir: dir, OutDir: dir,
		Scope:      &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}},
		Client:     apiTestClient(),
		Approved:   true,
		MassAssign: true,
	})
	sum, err := e.Run()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.Candidates == 0 {
		t.Fatalf("expected candidates > 0, summary: %+v", sum)
	}
	if findingFor(e, "role", "candidate") == nil {
		t.Fatalf("expected role candidate via Run, findings: %+v", e.findings)
	}
}
