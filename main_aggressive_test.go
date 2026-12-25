// Aggressive-mode CLI tests (cred-lane Batch 6, DESIGN.md §4.1/§4.4).
// These run cmdHunt against a local httptest server (the twin is
// not available on the VM; run the twin-based variants on the
// laptop — see REPORT.md). They assert the batch's hard rules:
// --aggressive never implies approval, never auto-allows a gate,
// is never default-on, and the run header/summary/manifest show
// the aggression state.
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/checkpoint"
)

func aggressiveHuntSetup(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	repoRoot, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[{"subdomain":"127.0.0.1","method":"GET","path":"/page","url":"` + srv.URL + `/page","params":["q"],"auth_required":false,"source":"test","first_seen":"","protocol":"rest"}]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repoRoot, "third_party"), filepath.Join(dir, "third_party")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func aggressivePayloadCands(t *testing.T, dir string) []core.Candidate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "candidates.json"))
	if err != nil {
		return nil
	}
	var out []core.Candidate
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	var payload []core.Candidate
	for _, c := range out {
		if isPayloadModule(c.Module) {
			payload = append(payload, c)
		}
	}
	return payload
}

func aggressivePayloadPassDone(t *testing.T, dir string) bool {
	t.Helper()
	l, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range l.Events() {
		if ev.Step == "hunt" && ev.Item == "payloads" && ev.Status == "done" {
			return true
		}
	}
	return false
}

func readRunManifest(t *testing.T, dir string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "run-manifest.json"))
	if err != nil {
		t.Fatalf("run-manifest.json not written: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// --aggressive without --approve payloads still runs payload-free
// (DESIGN.md §4.4): no payload candidates, no payload pass, and
// the manifest records aggression on with payloads off.
func TestAggressiveWithoutApproveRunsPayloadFree(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := aggressiveHuntSetup(t, srv)
	chdir(t, dir)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--aggressive"}); err != nil {
		t.Fatalf("cmdHunt --aggressive (no approve): %v", err)
	}
	if got := aggressivePayloadCands(t, dir); len(got) != 0 {
		t.Fatalf("--aggressive without --approve payloads: want 0 payload candidates, got %+v", got)
	}
	if aggressivePayloadPassDone(t, dir) {
		t.Fatal("--aggressive without --approve payloads: payload pass must not be checkpointed done")
	}
	m := readRunManifest(t, dir)
	if m["aggressive"] != true || m["aggression"] != "aggressive" {
		t.Fatalf("run manifest must record aggression on: %+v", m)
	}
	if m["rate_limit"] != float64(100) {
		t.Fatalf("run manifest rate_limit must stay at the scope rate 100 (aggression is depth, not speed): %+v", m)
	}
}

// --aggressive WITH --approve payloads arms the payload pass (the
// approval still comes from --approve, never from --aggressive),
// and a normal run records aggression off in its manifest.
func TestAggressiveWithApproveArmsPayloads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := aggressiveHuntSetup(t, srv)
	chdir(t, dir)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--aggressive", "--payloads", "--approve", "payloads"}); err != nil {
		t.Fatalf("cmdHunt --aggressive --payloads --approve payloads: %v", err)
	}
	if !aggressivePayloadPassDone(t, dir) {
		t.Fatal("approved aggressive run: payload pass must be checkpointed done")
	}
	if m := readRunManifest(t, dir); m["aggressive"] != true {
		t.Fatalf("aggressive run manifest must record aggressive=true: %+v", m)
	}
	dir2 := aggressiveHuntSetup(t, srv)
	chdir(t, dir2)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe"}); err != nil {
		t.Fatalf("cmdHunt normal: %v", err)
	}
	if m := readRunManifest(t, dir2); m["aggressive"] != false || m["aggression"] != "normal" {
		t.Fatalf("normal run manifest must record aggression off: %+v", m)
	}
}

// NEXT5: --yes exists but is INSTALL consent only — it must
// never arm auto-approve/payloads. --yes + --no-install is a
// loud contradiction refusal. --auto-approve is the explicit
// per-run gate opt-in (user order 22 Dec 2026): hunt accepts
// it, arms payload mode by itself, banners it, and records it
// in the manifest - while scope/destructive guards stay.
func TestAggressiveRefusesYesAcceptsAutoApprove(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := aggressiveHuntSetup(t, srv)
	chdir(t, dir)
	if autoApproveOn([]string{"--yes"}) {
		t.Fatal("--yes must never turn auto-approve on (install consent only)")
	}
	err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--yes", "--no-install"})
	if err == nil {
		t.Fatal("cmdHunt --yes --no-install must be refused")
	}
	if !strings.Contains(err.Error(), "contradict") {
		t.Fatalf("cmdHunt --yes/--no-install refusal must name the contradiction: %v", err)
	}
	// --auto-approve alone (no --payloads, no --approve):
	// payload mode armed by the opt-in itself.
	resetAutoApproveRegistry()
	dir2 := aggressiveHuntSetup(t, srv)
	chdir(t, dir2)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--auto-approve"}); err != nil {
		t.Fatalf("cmdHunt --auto-approve: %v", err)
	}
	if !aggressivePayloadPassDone(t, dir2) {
		t.Fatal("--auto-approve alone must arm the payload pass (no separate --payloads)")
	}
	m := readRunManifest(t, dir2)
	if m["auto_approve"] != true {
		t.Fatalf("run manifest must record auto_approve=true: %+v", m)
	}
	if cnt, _ := m["auto_approved_count"].(float64); cnt < 1 {
		t.Fatalf("run manifest must record auto-approved gate count >=1: %+v", m)
	}
	// Audit file exists in the run dir with source=auto-approve.
	data, err := os.ReadFile(filepath.Join(dir2, "auto-approve-audit.jsonl"))
	if err != nil {
		t.Fatalf("auto-approve-audit.jsonl must exist: %v", err)
	}
	if !strings.Contains(string(data), `"source":"auto-approve"`) || !strings.Contains(string(data), `"gate":"payloads"`) {
		t.Fatalf("audit must record the payloads gate with source=auto-approve: %s", data)
	}
	// Without the flag the manifest records auto-approve off.
	resetAutoApproveRegistry()
	dir3 := aggressiveHuntSetup(t, srv)
	chdir(t, dir3)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe"}); err != nil {
		t.Fatalf("cmdHunt normal: %v", err)
	}
	if m := readRunManifest(t, dir3); m["auto_approve"] != false {
		t.Fatalf("normal run manifest must record auto_approve=false: %+v", m)
	}
	if aggressivePayloadPassDone(t, dir3) {
		t.Fatal("without --auto-approve/--approve the payload pass must stay off")
	}
}

// A scope file that tries to enable aggressive mode refuses the
// run at startup (DESIGN.md §4.1): aggression is per-run only.
func TestAggressiveScopeFileRefusesHunt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := aggressiveHuntSetup(t, srv)
	scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\naggressive: true\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	chdir(t, dir)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe"}); err == nil {
		t.Fatal("a scope file with aggressive: true must refuse the hunt")
	} else if !strings.Contains(err.Error(), "aggressive") {
		t.Fatalf("refusal must name aggression: %v", err)
	}
}

// --destructive stays refused under --aggressive: aggression
// never lifts the destructive ban.
func TestAggressiveStillRefusesDestructive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := aggressiveHuntSetup(t, srv)
	chdir(t, dir)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--aggressive", "--destructive"}); err == nil {
		t.Fatal("--aggressive --destructive must be refused")
	}
}
