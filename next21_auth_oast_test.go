package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/events"
	"shikari/core/sessions"
)

// NEXT21 gap 2/6: one live session (expired/missing test-b)
// is degraded everywhere -- hunt prompt, coverage banner,
// auth-surface blocked record, report banner extraction.
func TestNext21SingleSessionDegradedTruth(t *testing.T) {
	if p := authSessionPrompt(1); !strings.Contains(p, "degraded") || !strings.Contains(p, "auth capture --role test-b") {
		t.Fatalf("hunt prompt for 1 live session must name degraded + exact capture: %q", p)
	}
	if p := authSessionPrompt(2); p != "" {
		t.Fatalf("pair live must not prompt: %q", p)
	}
	banner := events.AuthCoverageBanner(1, 10, 2)
	if !strings.Contains(banner, "Authenticated IDOR swap NOT tested") || !strings.Contains(banner, "degraded") {
		t.Fatalf("1-session banner: %q", banner)
	}
	if got := events.AuthCoverageBanner(2, 10, 2); got != "" {
		t.Fatalf("pair banner must be empty: %q", got)
	}
	dir := t.TempDir()
	if got := writeAuthCoverage(dir, 1); !strings.Contains(got, "degraded") {
		t.Fatalf("writeAuthCoverage(1) banner: %q", got)
	}
	data, err := os.ReadFile(filepath.Join(dir, "auth-surface.json"))
	if err != nil || !strings.Contains(string(data), "DEGRADED: only 1 live session") {
		t.Fatalf("auth-surface blocked record: err=%v data=%s", err, data)
	}
	ev := events.AuthCoverage(1, 10, 2)
	if ev.Verdict != "degraded-single-session" {
		t.Fatalf("event verdict: %q", ev.Verdict)
	}
	m := &bundleModel{Coverage: "journal: 3 records | auth: " + banner + " | caps: x"}
	if got := authHoleBanner(m); !strings.Contains(got, "IDOR swap NOT tested") {
		t.Fatalf("report banner extraction missed degraded hole: %q", got)
	}
}

// NEXT21 gap 2: expired session exact re-capture step carries
// role + target + own-account + auth test proof.
func TestNext21RecaptureMessageExact(t *testing.T) {
	msg := sessions.RecaptureMessage("test-b", "127.0.0.1")
	for _, want := range []string{"degraded", "auth capture --role test-b --target 127.0.0.1 --own-account", "auth test", "auth add --role test-b"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("recapture message missing %q: %q", want, msg)
		}
	}
	if strings.Contains(msg, "paste a fresh cookie") && !strings.Contains(msg, "capture") {
		t.Fatalf("paste-only guidance regressed: %q", msg)
	}
}

// NEXT21 gap 3: CA guidance exact per OS + consequence honest
// (capture unaffected, recorded browsing degraded).
func TestNext21CAGuidanceExact(t *testing.T) {
	info := caInfo{PEMPath: "/home/u/config/shikari-ca.pem", CERPath: "/home/u/config/shikari-ca.cer", Thumbprint: "ABC123"}
	linux := caTrustGuidance("linux", info)
	for _, want := range []string{"shikari ca install", "NSS", "certutil", "Firefox", "undo"} {
		if !strings.Contains(linux, want) {
			t.Fatalf("linux guidance missing %q: %q", want, linux)
		}
	}
	if !strings.Contains(caTrustGuidance("darwin", info), "add-trusted-cert") {
		t.Fatal("darwin guidance must name add-trusted-cert")
	}
	if !strings.Contains(caTrustGuidance("windows", info), "CurrentUser") {
		t.Fatal("windows guidance must name CurrentUser store")
	}
	if !strings.Contains(caConsequence, "auth capture") || !strings.Contains(caConsequence, "unaffected") {
		t.Fatalf("consequence must split capture vs recorded browsing: %q", caConsequence)
	}
	home := t.TempDir()
	if _, err := ensureCAInfo(home); err != nil {
		t.Fatal(err)
	}
	sig := caSignal(home, false)
	if sig.Status == "PASS" && !strings.Contains(sig.Detail, "trusted") {
		t.Fatalf("ca signal PASS without trust proof: %+v", sig)
	}
	if sig.Status != "PASS" && !strings.Contains(sig.Fix, "ca install") && !strings.Contains(sig.Fix, "add-trusted-cert") {
		t.Fatalf("ca signal fix must be exact step: %+v", sig)
	}
}

// NEXT21 gap 1: rotated interactions stay in the harvest log
// list (pre-rotation callback still resolves post-rotation).
func TestNext21RotatedLogsHarvestable(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, "config")
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"oast-interactions.jsonl", "oast-interactions.jsonl.1", "oast-interactions.jsonl.2"} {
		if err := os.WriteFile(filepath.Join(cfg, name), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logs := oastInteractionsLogs(home, nil)
	joined := strings.Join(logs, " ")
	for _, want := range []string{"oast-interactions.jsonl.1", "oast-interactions.jsonl.2"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("rotated log %s missing from harvest list: %v", want, logs)
		}
	}
}

// NEXT21 gap 6: report auth/IDOR section sach -- pair-live,
// degraded and not-recorded all named, counts distinct.
func TestNext21ReportAuthIDORSection(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "auth-surface.json"),
		[]byte(`{"live_sessions":1,"raw_unauth_401_403":9,"distinct_patterns":2,"banner":"Authenticated IDOR swap NOT tested - degraded","blocked":"DEGRADED: only 1 live session"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "idor-report.json"),
		[]byte(`{"extracted":9,"tested":0,"leaked":0,"selection":"A=test-a","skipped_expired":["test-b"],"live_check":[{"role":"test-a","state":"live"},{"role":"test-b","state":"expired"}]}`), 0o600)
	m := &bundleModel{}
	loadReportSections(m, dir)
	md := reportSectionsMD(m)
	for _, want := range []string{"## Auth / IDOR coverage", "DEGRADED - only 1 live session",
		"test-b=expired", "extracted 9", "tested 0", "leaked 0", "Expired session(s) skipped: test-b",
		"auth capture --role <role>"} {
		if !strings.Contains(md, want) {
			t.Fatalf("auth/IDOR section missing %q:\n%s", want, md)
		}
	}
	empty := &bundleModel{}
	loadReportSections(empty, t.TempDir())
	if md := reportSectionsMD(empty); !strings.Contains(md, "Auth/IDOR: not-recorded") {
		t.Fatalf("not-recorded auth section missing:\n%s", md)
	}
}
