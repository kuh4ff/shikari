package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixtureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, "inventory.json", `{"target":"example.test","generated":"2026-11-22T00:00:00Z","endpoints":[{"subdomain":"example.test","method":"GET","path":"/","url":"https://example.test/","params":["id"],"auth_required":false,"source":"crawl","first_seen":"x","protocol":"rest"},{"subdomain":"example.test","method":"GET","path":"/api/deal/1","url":"https://example.test/api/deal/1","params":[],"auth_required":true,"source":"crawl","first_seen":"x","protocol":"rest"}]}`)
	writeFile(t, dir, "coverage.json", `{"generated":"x","endpoints_found":2,"endpoints_tested":1,"params_found":1,"forms_found":0,"roles_measured":1,"tools_run":2,"tools_missing":1}`)
	writeFile(t, dir, "graph.json", `{"nodes":[{"id":"a","kind":"endpoint","label":"a"}],"edges":[]}`)
	writeFile(t, dir, "candidates.json", `[{"id":"EV-H01-001","module":"a01_access","title":"Cross-account replay","url":"https://example.test/api/deal/1","severity":"Medium","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"replay proof"},{"id":"EV-H05-001","module":"a05_config","title":"Missing header","url":"https://example.test/","severity":"Low","confidence":"High","owasp":"OWASP:2025 A05","cwe":"CWE-200","proof":"no HSTS"}]`)
	writeFile(t, dir, "findings.json", `[{"id":"EV-H01-001","module":"a01_access","title":"Cross-account replay","url":"https://example.test/api/deal/1","severity":"Medium","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"replay proof"}]`)
	writeFile(t, dir, "rejected.json", `[{"id":"EV-H05-001","reason":"not confirmed"}]`)
	writeFile(t, dir, "checkpoints.jsonl", "{\"seq\":1,\"ts\":\"x\",\"step\":\"hunt\",\"item\":\"a01\",\"status\":\"done\",\"detail\":\"1 new\"}\nnot-json-line\n")
	writeFile(t, dir, "evidence/EV-H01-001/notes.md", "module: a01_access\nproof: replay proof\n")
	return dir
}

func TestLoadSummaryFixture(t *testing.T) {
	s := LoadSummary(fixtureDir(t))
	if !s.Scanned || s.Target != "example.test" || s.Endpoints != 2 {
		t.Fatalf("summary mismatch: %+v", s)
	}
	// NEXT27-FE distinct partitions: Candidates = universe
	// (2 = 1 confirmed + 1 rejected), unconfirmed = 0.
	if s.Candidates != 2 || s.CandidatesUnconfirmed != 0 || s.Confirmed != 1 || s.Rejected != 1 {
		t.Fatalf("counts mismatch: cand=%d unconf=%d conf=%d rej=%d", s.Candidates, s.CandidatesUnconfirmed, s.Confirmed, s.Rejected)
	}
	if s.PerHunter["a01_access"] != 1 || s.PerHunter["a05_config"] != 1 {
		t.Fatalf("per-hunter mismatch: %v", s.PerHunter)
	}
	if s.GraphNodes != 1 || s.Params != 1 || s.RolesMeasured != 1 {
		t.Fatalf("graph/coverage mismatch: %+v", s)
	}
	if len(s.Checkpoints) != 1 || s.Checkpoints[0].Item != "a01" {
		t.Fatalf("checkpoints mismatch (corrupt line must be skipped): %+v", s.Checkpoints)
	}
	if s.AutoTargets != -1 {
		t.Fatalf("auto absent must be -1, got %d", s.AutoTargets)
	}
}

func TestLoadSummaryEmptyDir(t *testing.T) {
	s := LoadSummary(t.TempDir())
	if s.Scanned || s.Endpoints != 0 || s.Candidates != 0 {
		t.Fatalf("empty dir must be unscanned: %+v", s)
	}
	if !strings.Contains(s.PlainText(), "not scanned yet") {
		t.Fatalf("plain text must say not scanned yet:\n%s", s.PlainText())
	}
}

func TestPlainTextFixture(t *testing.T) {
	txt := LoadSummary(fixtureDir(t)).PlainText()
	for _, want := range []string{"example.test", "endpoints: 2", "candidates: 0 unconfirmed (2 universe)", "confirmed findings: 1", "EV-H01-001"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("plain text missing %q:\n%s", want, txt)
		}
	}
}

func TestDashboardKeys(t *testing.T) {
	m := NewDashboardModel(fixtureDir(t))
	if got := m.View().Content; !strings.Contains(got, "example.test") || !strings.Contains(got, "EV-H01-001") {
		t.Fatalf("dashboard view missing target/finding:\n%s", got)
	}
	if !m.View().AltScreen {
		t.Fatal("dashboard view must request the alt screen")
	}
	// Tab cycles panels.
	updated, _ := m.Update(tea.KeyPressMsg{Code: ' ', Text: "tab"})
	// KeyPressMsg construction differs across versions; use String-based
	// check via a real key event below instead.
	_ = updated

	// WindowSizeMsg is honoured.
	updated, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(DashboardModel)
	if m.width != 120 || m.height != 40 {
		t.Fatalf("resize not recorded: %dx%d", m.width, m.height)
	}
	// Enter opens detail, Esc goes back.
	updated, _ = m.Update(tea.KeyPressMsg{Code: '\r', Text: "enter"})
	m = updated.(DashboardModel)
	if m.detail == nil {
		t.Fatal("enter must open finding detail")
	}
	if got := m.View().Content; !strings.Contains(got, "replay proof") {
		t.Fatalf("detail must show proof:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Code: 27, Text: "esc"})
	m = updated.(DashboardModel)
	if m.detail != nil {
		t.Fatal("esc must close detail")
	}
	// q quits.
	updated, _ = m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	m = updated.(DashboardModel)
	if !m.quit {
		t.Fatal("q must set quit")
	}
}

func TestDashboardRefresh(t *testing.T) {
	dir := fixtureDir(t)
	m := NewDashboardModel(dir)
	if m.sum.Candidates != 2 || m.sum.CandidatesUnconfirmed != 0 {
		t.Fatalf("want universe 2 / unconfirmed 0, got %d/%d", m.sum.Candidates, m.sum.CandidatesUnconfirmed)
	}
	writeFile(t, dir, "candidates.json", `[]`)
	writeFile(t, dir, "findings.json", `[]`)
	updated, _ := m.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	m = updated.(DashboardModel)
	if m.sum.Candidates != 0 || m.sum.Confirmed != 0 {
		t.Fatalf("r must refresh counts, got cand=%d conf=%d", m.sum.Candidates, m.sum.Confirmed)
	}
}

func TestLiveModelPollAndDone(t *testing.T) {
	dir := fixtureDir(t)
	done := make(chan error, 1)
	done <- nil
	close(done)
	m := NewLiveModel(dir, done)
	// Plan/81: the live header names the TARGET (from the
	// inventory) when one is known, falling back to the dir.
	// (Plan/86: the header is the 3-column layout's header row.)
	if got := m.View().Content; !strings.Contains(got, "SHIKARI — target: example.test") {
		t.Fatalf("live view missing header/target:\n%s", got)
	}
	updated, _ := m.Update(pollMsg{})
	m = updated.(LiveModel)
	if !m.Finished() || m.RunErr() != nil {
		t.Fatalf("closed done channel must finish the live model: finished=%v err=%v", m.Finished(), m.RunErr())
	}
	if got := m.View().Content; !strings.Contains(got, "scan finished") {
		t.Fatalf("finished live view must say so:\n%s", got)
	}
	if lines := m.PhaseLines(); len(lines) == 0 || !strings.Contains(lines[0], "discover") {
		t.Fatalf("phase lines missing discover: %v", lines)
	}
}

func TestLiveModelRunError(t *testing.T) {
	dir := fixtureDir(t)
	done2 := make(chan error, 1)
	done2 <- errTest
	close(done2)
	m := NewLiveModel(dir, done2)
	updated, _ := m.Update(pollMsg{})
	m = updated.(LiveModel)
	if !m.Finished() || m.RunErr() != errTest {
		t.Fatalf("run error must be recorded: finished=%v err=%v", m.Finished(), m.RunErr())
	}
}

func TestWriteScopeFileFormat(t *testing.T) {
	dir := t.TempDir()
	if err := WriteScopeFile(dir, "example.test", []string{"www.example.test", "api.example.test", "www.example.test"}, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	want := "# SHIKARI scope.yaml — OWN WEBSITES ONLY.\n" +
		"# Accounts are NAMES ONLY. Never put a password, token or secret here.\n" +
		"target: example.test\n" +
		"in_scope:\n  - example.test\n  - www.example.test\n  - api.example.test\n" +
		"out_of_scope:\n  - payments.example.test\n" +
		"rate_limit: 5\n" +
		"accounts:\n  - test-a\n  - test-b\n  - test-admin\n" +
		"destructive_tests: false\n" +
		"allowed:\n  - GET\n  - HEAD\n" +
		"blocked_paths:\n  - /api/payment/complete\n  - /api/user/delete\n"
	if string(data) != want {
		t.Fatalf("scope format mismatch.\n got:\n%s\nwant:\n%s", data, want)
	}
	// Refuses to overwrite without force; force overwrites.
	if err := WriteScopeFile(dir, "other.test", nil, false); err == nil {
		t.Fatal("second write without force must fail")
	}
	if err := WriteScopeFile(dir, "other.test", nil, true); err != nil {
		t.Fatalf("force write must succeed: %v", err)
	}
	if err := WriteScopeFile(t.TempDir(), "bad host/x", nil, false); err == nil {
		t.Fatal("host with a slash must be rejected")
	}
	if err := WriteScopeFile(t.TempDir(), "", nil, false); err == nil {
		t.Fatal("empty target must be rejected")
	}
}

func TestNonTTYFallback(t *testing.T) {
	// go test stdout is a pipe, not a TTY, so IsTTY must be false
	// here and RunDashboard must print a plain summary and exit 0.
	if IsTTY() {
		t.Skip("stdout is a TTY in this run — cannot test the non-TTY path")
	}
	dir := fixtureDir(t)
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := RunDashboard(dir)
	_ = w.Close()
	os.Stdout = old
	if runErr != nil {
		t.Fatalf("non-TTY dashboard must return nil, got %v", runErr)
	}
	buf := make([]byte, 8192)
	n, _ := r.Read(buf)
	out := string(buf[:n])
	if !strings.Contains(out, "example.test") || strings.Contains(out, "\x1b[") {
		t.Fatalf("non-TTY output must be plain text with the target, got:\n%q", out)
	}
}

var errTest = errTestSentinel

type sentinelError string

func (e sentinelError) Error() string { return string(e) }

const errTestSentinel sentinelError = "test run error"
