package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// Plan/81: a findings.json holding the withdrawn H16 rows must
// read as 0 confirmed in the TUI, with the rows demoted to
// candidates.
func TestLoadSummaryDemotesLabelled(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "inventory.json", `{"target":"kuashal.tech","endpoints":[{"method":"GET","path":"/contact","url":"https://kuashal.tech/contact","params":["text"],"forms":[]}]}`)
	writeFile(t, dir, "candidates.json", `[{"id":"EV-H16-001","module":"h16_payload","title":"Reflected input: parameter value appears verbatim in the response (candidate)","url":"https://kuashal.tech/contact?text=%5BPAYLOAD%5D","severity":"Medium","confidence":"Low","owasp":"OWASP:2025 A03","cwe":"CWE-79","proof":"Reflection is not exploitation."}]`)
	writeFile(t, dir, "findings.json", `[{"id":"EV-H16-001","module":"h16_payload","title":"Reflected input: parameter value appears verbatim in the response (candidate)","url":"https://kuashal.tech/contact?text=%5BPAYLOAD%5D","severity":"Medium","confidence":"Low","owasp":"OWASP:2025 A03","cwe":"CWE-79","proof":"Reflection is not exploitation."}]`)
	writeFile(t, dir, "rejected.json", `[]`)
	s := LoadSummary(dir)
	if s.Confirmed != 0 {
		t.Fatalf("labelled H16 rows must read as 0 confirmed, got %d", s.Confirmed)
	}
	if s.Candidates != 1 {
		t.Fatalf("demoted H16 row must count as 1 candidate, got %d", s.Candidates)
	}
	if got := s.PlainText(); strings.Contains(got, "confirmed findings: 1") || !strings.Contains(got, "confirmed findings: 0") {
		t.Fatalf("plain text must say 0 confirmed:\n%s", got)
	}
	// A genuine finding still counts.
	writeFile(t, dir, "findings.json", `[{"id":"EV-H01-001","module":"a01_access","title":"Cross-account replay","url":"https://example.test/api/deal/1","severity":"Medium","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"replay proof"}]`)
	s = LoadSummary(dir)
	if s.Confirmed != 1 || s.Candidates != 1 {
		t.Fatalf("genuine finding must count: conf=%d cand=%d", s.Confirmed, s.Candidates)
	}
}

func TestAppendScopeHost(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config/scope.yaml", "target: kuashal.tech\nin_scope:\n  - kuashal.tech\n  - www.kuashal.tech\nout_of_scope:\n  - payments.kuashal.tech\n")
	path := filepath.Join(dir, "config", "scope.yaml")
	added, err := AppendScopeHost(path, "api.kuashal.tech")
	if err != nil || !added {
		t.Fatalf("append must add a new host: added=%v err=%v", added, err)
	}
	added, err = AppendScopeHost(path, "api.kuashal.tech")
	if err != nil || added {
		t.Fatalf("second append must be a no-op: added=%v err=%v", added, err)
	}
	added, err = AppendScopeHost(path, "kuashal.tech")
	if err != nil || added {
		t.Fatalf("the scope target itself must be a no-op: added=%v err=%v", added, err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "  - api.kuashal.tech\n") {
		t.Fatalf("scope file must list the new host:\n%s", data)
	}
	if !strings.Contains(string(data), "target: kuashal.tech\n") {
		t.Fatalf("target line must be untouched:\n%s", data)
	}
	// No in_scope section: one is added after target:.
	dir2 := t.TempDir()
	writeFile(t, dir2, "config/scope.yaml", "target: example.test\nrate_limit: 5\n")
	added, err = AppendScopeHost(filepath.Join(dir2, "config", "scope.yaml"), "api.example.test")
	if err != nil || !added {
		t.Fatalf("append without an in_scope section must add one: added=%v err=%v", added, err)
	}
	data, _ = os.ReadFile(filepath.Join(dir2, "config", "scope.yaml"))
	if !strings.Contains(string(data), "in_scope:\n  - api.example.test\n") {
		t.Fatalf("in_scope section must be created:\n%s", data)
	}
}

func TestIsOwnSite(t *testing.T) {
	old := OwnSites
	OwnSites = []string{"example.com", "example.org"}
	defer func() { OwnSites = old }()
	for _, h := range []string{"example.com", "www.example.com", "api.example.com", "example.org"} {
		if !IsOwnSite(h) {
			t.Fatalf("%s must be an own site", h)
		}
	}
	for _, h := range []string{"evil.example.net", "example.com.evil.com", "notexample.com"} {
		if IsOwnSite(h) {
			t.Fatalf("%s must NOT be an own site", h)
		}
	}
}

func TestSessionListAndDelete(t *testing.T) {
	base := t.TempDir()
	if got := ListSessions(base); len(got) != 0 {
		t.Fatalf("empty base must list no sessions, got %d", len(got))
	}
	dir, err := NewSessionDir(base, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("new session dir must exist: %v", err)
	}
	writeFile(t, dir, "config/scope.yaml", "target: example.test\nin_scope:\n  - example.test\n")
	writeFile(t, dir, "inventory.json", `{"target":"example.test","endpoints":[{"method":"GET","path":"/","url":"https://example.test/","params":[],"forms":[]}]}`)
	writeFile(t, dir, "candidates.json", `[{"id":"EV-H01-001","module":"a01_access","title":"Cross-account replay","url":"https://example.test/api/deal/1","severity":"Medium","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"replay proof"}]`)
	writeFile(t, dir, "findings.json", `[]`)
	entries := ListSessions(base)
	if len(entries) != 1 {
		t.Fatalf("must list 1 session, got %d", len(entries))
	}
	e := entries[0]
	if e.Target != "example.test" || e.Status != "done" || e.Endpoints != 1 || e.Candidates != 1 {
		t.Fatalf("session entry mismatch: %+v", e)
	}
	if txt := SessionSummaryText(base, "AI: OFF — no key (SHIKARI_AI_API_KEY unset). fallback: deterministic rule engine + lexical RAG."); !strings.Contains(txt, "example.test") || !strings.Contains(txt, "AI: OFF") {
		t.Fatalf("session summary must list the session + AI line:\n%s", txt)
	}
	if err := DeleteSession(base, e.ID); err != nil {
		t.Fatal(err)
	}
	if got := ListSessions(base); len(got) != 0 {
		t.Fatalf("deleted session must be gone, got %d", len(got))
	}
	if err := DeleteSession(base, "../escape"); err == nil {
		t.Fatal("delete must refuse a path-traversal id")
	}
}

func TestSessionModelKeys(t *testing.T) {
	base := t.TempDir()
	dir, err := NewSessionDir(base, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "config/scope.yaml", "target: example.test\nin_scope:\n  - example.test\n")
	writeFile(t, dir, "inventory.json", `{"target":"example.test","endpoints":[]}`)
	m := NewSessionModel(base, AIProbingLine)
	if got := m.View().Content; !strings.Contains(got, "New session") || !strings.Contains(got, "AI: probing") {
		t.Fatalf("session view must show New session + AI probing line:\n%s", got)
	}
	updated, _ := m.Update(AIProbeMsg{Line: "AI: OFF — no key (SHIKARI_AI_API_KEY unset). fallback: deterministic rule engine + lexical RAG."})
	m = updated.(SessionModel)
	if got := m.View().Content; !strings.Contains(got, "AI: OFF") || !strings.Contains(got, "example.test") {
		t.Fatalf("session view must show the AI line + the past session:\n%s", got)
	}
	// Down to the session row, Enter resumes it.
	updated, _ = m.Update(tea.KeyPressMsg{Text: "down"})
	m = updated.(SessionModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(SessionModel)
	if m.Choice().Kind != "resume" || m.Choice().Entry == nil || m.Choice().Entry.Target != "example.test" {
		t.Fatalf("down+enter must resume the session, got %+v", m.Choice())
	}
	// n chooses new; q quits.
	m = NewSessionModel(base, "")
	updated, _ = m.Update(tea.KeyPressMsg{Text: "n"})
	m = updated.(SessionModel)
	if m.Choice().Kind != "new" {
		t.Fatalf("n must choose new, got %+v", m.Choice())
	}
	m = NewSessionModel(base, "")
	updated, _ = m.Update(tea.KeyPressMsg{Text: "q"})
	m = updated.(SessionModel)
	if m.Choice().Kind != "quit" || !m.Quit() {
		t.Fatalf("q must quit, got %+v quit=%v", m.Choice(), m.Quit())
	}
}

func TestDashboardSplitLabels(t *testing.T) {
	m := NewDashboardModel(fixtureDir(t))
	if got := m.View().Content; !strings.Contains(got, "Results — Confirmed (1) · Candidates (2) · Rejected (1)") {
		t.Fatalf("dashboard title must split the three groups:\n%s", got)
	}
	if got := m.View().Content; !strings.Contains(got, "[CONFIRMED]") || !strings.Contains(got, "[candidate]") {
		t.Fatalf("dashboard items must carry their status labels:\n%s", got)
	}
}
