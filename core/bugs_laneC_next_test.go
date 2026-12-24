package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Bugs lane C (next): findings-exit and report-file tools must
// journal done, not failed/degraded-empty; a plain failure stays
// failed (control).
func TestBugsLaneCJournalParsedAndTolerated(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	one := 1
	JournalToolRunParsed("gitleaks", []string{"gitleaks", "dir", "staged"}, 1, 50, nil, nil, "", &one, "parsed output channel")
	zero := 0
	JournalToolRunParsed("trufflehog", []string{"trufflehog", "filesystem", "staged"}, 0, 50, nil, nil, "", &zero, "parsed NDJSON hits")
	JournalToolRunTolerated("gf", []string{"gf", "xss"}, 1, 5, nil, nil, "gf: tolerated exit 1 (result, not failure)")
	JournalToolRun("httpx", []string{"httpx"}, 1, 5, nil, nil, "httpx failed (exit 1)")
	StopCapture()
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	byTool := map[string]ToolRun{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var tr ToolRun
		if err := json.Unmarshal([]byte(line), &tr); err != nil {
			t.Fatal(err)
		}
		byTool[tr.Tool] = tr
	}
	if g := byTool["gitleaks"]; g.Status != ToolStatusDone || g.ExitCode != 1 || g.ParsedCount == nil || *g.ParsedCount != 1 {
		t.Errorf("gitleaks leaks-found = %+v, want done exit=1 parsed=1", g)
	}
	if th := byTool["trufflehog"]; th.Status != ToolStatusDone || th.ParsedCount == nil || *th.ParsedCount != 0 {
		t.Errorf("trufflehog clean = %+v, want done parsed=0 (not degraded-empty)", th)
	}
	if gf := byTool["gf"]; gf.Status != ToolStatusDone || gf.Reason == "" {
		t.Errorf("gf tolerated = %+v, want done with evidence reason", gf)
	}
	if hx := byTool["httpx"]; hx.Status != ToolStatusFailed {
		t.Errorf("httpx plain failure = %q, want failed (control)", hx.Status)
	}
}

// Bugs lane C (next): session material replays only at its
// bound target; legacy unbound domainless/Bearer material never
// replays; domain-recorded unbound cookies still match by domain.
func TestBugsLaneCSessionTargetBinding(t *testing.T) {
	bound := Session{Role: "test-a", Target: "example.com", Cookie: "s=1",
		Headers: map[string]string{"Authorization": "Bearer x"}}
	if got := bound.HeaderForURL("https://other.test/"); got != "" {
		t.Errorf("bound cookie replayed at other host: %q", got)
	}
	if got := bound.HeaderForURL("https://api.example.com/"); got != "s=1" {
		t.Errorf("bound cookie at subdomain = %q, want s=1", got)
	}
	if h := bound.AuthHeaders("https://other.test/"); len(h) != 0 {
		t.Errorf("bound auth headers replayed at other host: %v", h)
	}
	unbound := Session{Role: "test-a", Cookie: "s=2",
		Cookies: []SessionCookie{{Name: "s", Value: "2"}},
		Headers: map[string]string{"Authorization": "Bearer y"}}
	if got := unbound.HeaderForURL("https://example.com/"); got != "" {
		t.Errorf("unbound domainless cookie replayed: %q", got)
	}
	if h := unbound.AuthHeaders("https://example.com/"); len(h) != 0 {
		t.Errorf("unbound Bearer replayed: %v", h)
	}
	domained := Session{Role: "test-a", Cookies: []SessionCookie{{Name: "s", Value: "3", Domain: "example.com", Path: "/"}}}
	if got := domained.HeaderForURL("https://api.example.com/"); got != "s=3" {
		t.Errorf("domain-recorded cookie = %q, want s=3", got)
	}
	if got := domained.HeaderForURL("https://other.test/"); got != "" {
		t.Errorf("domain-recorded cookie at other host: %q", got)
	}
	if got := bound.HeaderFor(""); got != "" {
		t.Errorf("HeaderFor empty host = %q, want empty", got)
	}
}

// Bugs lane C (next): LoadSessionsForTarget has no legacy
// unbound fallback.
func TestBugsLaneCLoadSessionsForTargetNoLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.json")
	doc := `{"version":1,"sessions":[` +
		`{"role":"test-a","cookies":[{"name":"s","value":"legacy"}]},` +
		`{"role":"test-b","target":"example.com","cookies":[{"name":"s","value":"bound"}]}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSessionsForTarget(path, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Role != "test-b" {
		t.Fatalf("sessions for target = %+v, want only bound test-b", got)
	}
	got, err = LoadSessionsForTarget(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("no target must yield no sessions, got %+v", got)
	}
}

// Bugs lane C (next): cancelling during a 429 pause returns
// promptly and consumes no slot.
func TestBugsLaneCHostGateWaitCtxCancel(t *testing.T) {
	resetCountersForTest()
	defer resetCountersForTest()
	hostGateReport("cancel.test", 429, "300")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	err := hostGateWaitCtx(ctx, "cancel.test", 5)
	if err == nil {
		t.Fatal("cancelled gate wait must error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("gate wait ignored cancellation for %s", elapsed)
	}
}
