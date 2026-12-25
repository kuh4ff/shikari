package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/checkpoint"
	"shikari/core/sessions"
	"shikari/discovery"
	"shikari/twin"
)

// TestSessionPipelineTwin (plan/82 #5, #7): the session pipeline
// runs hunt --safe, validate, report and correlate against the
// twin — findings, rejected, reports and the rule board all land.
func TestSessionPipelineTwin(t *testing.T) {
	// Free port for the twin server (the laptop's twin serve may
	// already hold the default 12777).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	dir := t.TempDir()
	if err := twin.Setup(dir, port); err != nil {
		t.Fatalf("twin.Setup: %v", err)
	}
	srv := twin.New(port)
	_, stop, err := srv.Start()
	if err != nil {
		t.Fatalf("twin serve: %v", err)
	}
	defer stop()
	chdir(t, dir)
	if err := runSessionPipeline("127.0.0.1", "a01,a05", false, false, false); err != nil {
		t.Fatalf("runSessionPipeline: %v", err)
	}
	for _, name := range []string{"candidates.json", "findings.json", "rejected.json", "correlation.txt"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s missing after pipeline: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "reports", "report.md")); err != nil {
		t.Fatalf("reports/report.md missing after pipeline: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "correlation.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"R9-api-surface", "triggered", "R1-wordpress", "not triggered"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("correlation.txt must contain %q:\n%s", want, data)
		}
	}
	// Validate + report checkpoints were emitted (plan/82 #4).
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]bool{}
	for _, ev := range ckpt.Events() {
		steps[ev.Step+"/"+ev.Status] = true
	}
	for _, want := range []string{"validate/running", "validate/done", "report/running", "report/done", "hunt/running"} {
		if !steps[want] {
			t.Fatalf("checkpoints must contain %s, got %v", want, ckpt.Events())
		}
	}
}

// TestDiscoverDoneMarker (tui-blank fix, 2026-11-28): the scan
// closure writes discovery/done.json after a successful
// discover; the detached pipeline child runs discover first
// when the marker is absent (q-detach during discover).
func TestDiscoverDoneMarker(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	if discoverDoneMarkerPresent() {
		t.Fatal("marker must be absent in a fresh dir")
	}
	if err := writeDiscoverDoneMarker("www.hostinger.com"); err != nil {
		t.Fatalf("writeDiscoverDoneMarker: %v", err)
	}
	if !discoverDoneMarkerPresent() {
		t.Fatal("marker must be present after the write")
	}
	data, err := os.ReadFile(filepath.Join(dir, "discovery", "done.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"done":true`, `"target":"www.hostinger.com"`, `"at":`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("marker must contain %s, got %s", want, data)
		}
	}
}

// fakePrompter returns a fixed fresh session for any role.
type fakePrompter struct {
	fresh string
	calls []string
}

func (p *fakePrompter) PromptForSession(role string) (sessions.Session, error) {
	p.calls = append(p.calls, role)
	return sessions.ParseSessionInput([]byte(p.fresh), role)
}

// TestRepromptExpiredSessions (plan/82 #8): a role with a recorded
// past expiry is re-prompted and the fresh cookie is saved;
// untouched roles keep their sessions.
func TestRepromptExpiredSessions(t *testing.T) {
	dir := t.TempDir()
	st := sessions.NewStore(sessions.DefaultPath(dir))
	past := time.Now().Add(-time.Hour)
	expired := sessions.Session{Role: "test-a", Cookies: []sessions.Cookie{{Name: "session", Value: "old", Expires: &past}}}
	live := sessions.Session{Role: "test-b", Cookies: []sessions.Cookie{{Name: "session", Value: "live"}}}
	if err := st.Save([]sessions.Session{expired, live}); err != nil {
		t.Fatal(err)
	}
	// The expired role never reaches the probe: Session.Expired()
	// is decided from the recorded expiry alone.
	probe := func(url, header string) (int, error) { return 200, nil }
	p := &fakePrompter{fresh: "session=fresh123"}
	if err := repromptExpiredSessionsWithProbe(dir, "example.test", probe, p); err != nil {
		t.Fatalf("reprompt: %v", err)
	}
	if len(p.calls) != 1 || p.calls[0] != "test-a" {
		t.Fatalf("must prompt exactly for test-a, got %v", p.calls)
	}
	after, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	sess, ok := sessions.Find(after, "test-a")
	if !ok {
		t.Fatal("test-a must still be in the store after refresh")
	}
	if sess.Header() != "session=fresh123" {
		t.Fatalf("test-a must hold the fresh cookie, got %q", sess.Header())
	}
	if _, ok := sessions.Find(after, "test-b"); !ok {
		t.Fatal("test-b must be untouched")
	}
}

// TestRepromptExpiredSessionsNoPrompter: without a prompter
// (non-TTY) the expired role is dropped with the recovery message,
// not an error — and the store is left unchanged.
func TestRepromptExpiredSessionsNoPrompter(t *testing.T) {
	dir := t.TempDir()
	st := sessions.NewStore(sessions.DefaultPath(dir))
	past := time.Now().Add(-time.Hour)
	expired := sessions.Session{Role: "test-a", Cookies: []sessions.Cookie{{Name: "session", Value: "old", Expires: &past}}}
	if err := st.Save([]sessions.Session{expired}); err != nil {
		t.Fatal(err)
	}
	probe := func(url, header string) (int, error) { return 200, nil }
	if err := repromptExpiredSessionsWithProbe(dir, "example.test", probe, nil); err != nil {
		t.Fatalf("reprompt without prompter must not fail: %v", err)
	}
	after, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	sess, ok := sessions.Find(after, "test-a")
	if !ok || sess.Header() != "session=old" {
		t.Fatalf("store must be unchanged without a prompter, got %+v", after)
	}
}

// TestHuntRefusesWrongTargetInventory (P0, plan/82): scope target
// hpanel.hostinger.com, inventory rows only for 127.0.0.1 — the
// hunt must refuse BEFORE any request is sent (the httptest
// server counts hits: zero).
func TestHuntRefusesWrongTargetInventory(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: hpanel.hostinger.com\nin_scope:\n  - hpanel.hostinger.com\n  - 127.0.0.1\nrate_limit: 5\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
	if err := os.WriteFile(filepath.Join("config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[{"subdomain":"127.0.0.1","method":"GET","path":"/page","url":"` + srv.URL + `/page","auth_required":false,"source":"test","first_seen":"","protocol":"rest"}]}`
	if err := os.WriteFile("inventory.json", []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--target", "hpanel.hostinger.com"})
	if err == nil {
		t.Fatal("hunt must refuse an inventory with zero rows for its target")
	}
	if !strings.Contains(err.Error(), "no rows for target") || !strings.Contains(err.Error(), "hpanel.hostinger.com") {
		t.Fatalf("refusal must name the target: %v", err)
	}
	if hits != 0 {
		t.Fatalf("refused hunt must send zero requests, got %d hit(s)", hits)
	}
	if _, err := os.Stat("candidates.json"); !os.IsNotExist(err) {
		t.Fatalf("refused hunt must not write candidates.json")
	}
}

// TestCountInventoryRowsForTarget: exact host, subdomain, and
// unrelated-host rows (suffix traps like kuashal.tech.evil.com
// must not count).
func TestCountInventoryRowsForTarget(t *testing.T) {
	inv := discovery.Inventory{Target: "kuashal.tech", Endpoints: []discovery.Endpoint{
		{URL: "https://kuashal.tech/"},
		{URL: "https://api.kuashal.tech/v1"},
		{URL: "https://kuashal.tech.evil.com/"},
		{URL: "https://hpanel.hostinger.com/"},
		{URL: ""},
		{URL: "://bad"},
	}}
	if n := countInventoryRowsForTarget(inv, "kuashal.tech"); n != 2 {
		t.Fatalf("rows for kuashal.tech = %d, want 2 (host + subdomain)", n)
	}
	if n := countInventoryRowsForTarget(inv, "hpanel.hostinger.com"); n != 1 {
		t.Fatalf("rows for hpanel.hostinger.com = %d, want 1", n)
	}
	if n := countInventoryRowsForTarget(inv, "127.0.0.1"); n != 0 {
		t.Fatalf("rows for 127.0.0.1 = %d, want 0", n)
	}
}

// seedHuntDir writes a minimal scope.yaml + inventory for an
// httptest server into dir (the caller already chdir'd there).
func seedHuntDir(t *testing.T, srv *httptest.Server) {
	t.Helper()
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
	if err := os.WriteFile(filepath.Join("config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[{"subdomain":"127.0.0.1","method":"GET","path":"/page","url":"` + srv.URL + `/page","auth_required":false,"source":"test","first_seen":"","protocol":"rest"}]}`
	if err := os.WriteFile("inventory.json", []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestHuntRunningEvent (plan/82 #4): a hunt emits a running event
// per module, and payload-stats.json exists from hunt start even
// with payload mode off.
func TestHuntRunningEvent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	seedHuntDir(t, srv)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe"}); err != nil {
		t.Fatalf("cmdHunt: %v", err)
	}
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range ckpt.Events() {
		seen[ev.Step+"/"+ev.Item+"/"+ev.Status] = true
	}
	for _, want := range []string{"hunt/a01/running", "hunt/a01/done", "hunt/a05/running", "hunt/a05/done"} {
		if !seen[want] {
			t.Fatalf("checkpoints must contain %s, got %v", want, ckpt.Events())
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "payload-stats.json"))
	if err != nil {
		t.Fatalf("payload-stats.json missing: %v", err)
	}
	var ps struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(data, &ps); err != nil {
		t.Fatal(err)
	}
	if ps.Mode != "off" {
		t.Fatalf("payload mode = %q, want off", ps.Mode)
	}
}

// TestValidateReportCheckpoints (plan/82 #4): cmdValidate and
// cmdReport emit running + done checkpoints of their own.
func TestValidateReportCheckpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	seedHuntDir(t, srv)
	cands := `[{"id":"EV-A05-001","module":"a05_config","title":"Missing header","url":"` + srv.URL + `/page","severity":"Low","confidence":"High","owasp":"OWASP:2025 A05","cwe":"CWE-200","proof":"no HSTS"}]`
	if err := os.WriteFile("candidates.json", []byte(cands), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("findings.json", []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdValidate([]string{}); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	if err := cmdReport([]string{}); err != nil {
		t.Fatalf("cmdReport: %v", err)
	}
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range ckpt.Events() {
		seen[ev.Step+"/"+ev.Status] = true
	}
	for _, want := range []string{"validate/running", "validate/done", "report/running", "report/done"} {
		if !seen[want] {
			t.Fatalf("checkpoints must contain %s, got %v", want, ckpt.Events())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "reports", "report.md")); err != nil {
		t.Fatalf("reports/report.md missing: %v", err)
	}
}

// TestWritePayloadStats (plan/82 #3): the writer records mode +
// per-phase counts, and a later write replaces them in place.
func TestWritePayloadStats(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	writePayloadStats(dir, true, 120, 40, 5, 3)
	data, err := os.ReadFile("payload-stats.json")
	if err != nil {
		t.Fatal(err)
	}
	var ps struct {
		Mode  string `json:"mode"`
		GET   int    `json:"probes_sent_get"`
		POST  int    `json:"probes_sent_post"`
		WS    int    `json:"probes_sent_ws"`
		Cands int    `json:"candidates"`
	}
	if err := json.Unmarshal(data, &ps); err != nil {
		t.Fatal(err)
	}
	if ps.Mode != "on" || ps.GET != 120 || ps.POST != 40 || ps.WS != 5 || ps.Cands != 3 {
		t.Fatalf("payload stats mismatch: %+v", ps)
	}
	writePayloadStats(dir, false, 0, 0, 0, 0)
	data, err = os.ReadFile("payload-stats.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &ps); err != nil {
		t.Fatal(err)
	}
	if ps.Mode != "off" || ps.GET != 0 {
		t.Fatalf("payload stats must reset to mode off: %+v", ps)
	}
}

// TestHuntPreservesDiscoverCheckpoints (plan/82 #4): a fresh hunt
// keeps done discover/live/endpoints events, drops stale
// validate/report done events, and never keeps a running event.
func TestHuntPreservesDiscoverCheckpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	seedHuntDir(t, srv)
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []struct{ step, item string }{
		{"discover", "ports"}, {"live", "subdomains"}, {"endpoints", "inventory"},
		{"validate", "candidates"},
	} {
		if err := ckpt.Done(ev.step, ev.item, "seeded"); err != nil {
			t.Fatal(err)
		}
	}
	if err := ckpt.Running("discover", "ports", ""); err != nil {
		t.Fatal(err)
	}
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe"}); err != nil {
		t.Fatalf("cmdHunt: %v", err)
	}
	l, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]int{}
	for _, ev := range l.Events() {
		kept[ev.Step+"/"+ev.Item+"/"+ev.Status]++
	}
	for _, want := range []string{"discover/ports/done", "live/subdomains/done", "endpoints/inventory/done"} {
		if kept[want] != 1 {
			t.Fatalf("discover event %s must survive exactly once, got %d (all: %v)", want, kept[want], l.Events())
		}
	}
	if kept["validate/candidates/done"] != 0 {
		t.Fatalf("stale validate event must NOT survive a fresh hunt")
	}
	if kept["discover/ports/running"] != 0 {
		t.Fatalf("stale running event must NOT survive a fresh hunt")
	}
}

// TestPromptTargetSessionsTwoSessions (wave8-A): with 2
// sessions stored on a non-TTY, no prompt blocks the scan.
func TestPromptTargetSessionsTwoSessions(t *testing.T) {
	dir := t.TempDir()
	st := sessions.NewStore(sessions.DefaultPath(dir))
	a := sessions.Session{Role: "test-a", Cookies: []sessions.Cookie{{Name: "session", Value: "a"}}}
	b := sessions.Session{Role: "test-b", Cookies: []sessions.Cookie{{Name: "session", Value: "b"}}}
	if err := st.Save([]sessions.Session{a, b}); err != nil {
		t.Fatal(err)
	}
	if err := promptTargetSessions(dir, "example.test"); err != nil {
		t.Fatalf("two sessions must need no prompt: %v", err)
	}
}

// TestPromptTargetSessionsNoTTY (wave8-A): with 0 sessions on
// a non-TTY, no prompt is attempted and the scan proceeds.
func TestPromptTargetSessionsNoTTY(t *testing.T) {
	dir := t.TempDir()
	if err := promptTargetSessions(dir, "example.test"); err != nil {
		t.Fatalf("non-TTY with no sessions must not fail: %v", err)
	}
}
