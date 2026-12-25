// Census-deep tests (2026-11-27): H03 OTPwn wired into the hunt.
//
// Finding: ExtractOTPFlow had NO caller anywhere — the burp-otp
// module never emitted in any command, so the TUI board's H03 "not
// run" was a real bug (H05 precedent), not by-design. The fix adds
// a "burp-otp" case to the cmdHunt module switch (same --har input
// as h05). These tests prove the fix end to end on the hunt path:
//
//   - TestBurpOTPHuntEmitsCandidate: a HAR trace with a
//     verified-without-sent OTP anomaly yields one burp-otp
//     candidate (EV-H03-*) in candidates.json.
//   - TestBurpOTPHuntSkippedWithoutHAR: without --har the module
//     is skipped WITH a reason — a checkpoints.jsonl entry
//     (hunt/burp-otp/skipped) and no burp-otp candidate — never
//     invisible like h05 was.
//
// Run on the laptop (root package needs the full repo):
//
//	go test . -run 'TestBurpOTPHunt' -v -count=1
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

func censusH03Setup(t *testing.T, har string) string {
	t.Helper()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n  - POST\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[{"subdomain":"127.0.0.1","method":"GET","path":"/","url":"http://127.0.0.1/","protocol":"rest","source":"test"}]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if har != "" {
		if err := os.WriteFile(filepath.Join(dir, "trace.har"), []byte(har), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func censusH03Candidates(t *testing.T, dir string) []core.Candidate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "candidates.json"))
	if err != nil {
		t.Fatalf("candidates.json unreadable: %v", err)
	}
	var cands []core.Candidate
	if err := json.Unmarshal(data, &cands); err != nil {
		t.Fatal(err)
	}
	return cands
}

func TestBurpOTPHuntEmitsCandidate(t *testing.T) {
	// Verified-without-sent: the verify step returns 200 with no
	// earlier send for the same endpoint. No OTP code is guessed
	// or sent anywhere — the HAR is a static file.
	har := `{"log":{"entries":[
		{"request":{"url":"https://example.com/api/otp/verify"},"response":{"status":200}}
	]}}`
	dir := censusH03Setup(t, har)
	if err := cmdHunt([]string{"--safe", "--target", "127.0.0.1", "--modules", "burp-otp", "--har", "trace.har"}); err != nil {
		t.Fatalf("cmdHunt: %v", err)
	}
	found := false
	for _, c := range censusH03Candidates(t, dir) {
		if c.Module == "burp-otp" {
			found = true
			if !strings.HasPrefix(c.ID, "EV-H03-") {
				t.Fatalf("burp-otp candidate id wrong: %q", c.ID)
			}
			if !strings.Contains(c.Title, "(candidate)") {
				t.Fatalf("candidate title must keep the (candidate) suffix: %q", c.Title)
			}
		}
	}
	if !found {
		t.Fatalf("want a burp-otp candidate, got %+v", censusH03Candidates(t, dir))
	}
}

func TestBurpOTPHuntSkippedWithoutHAR(t *testing.T) {
	dir := censusH03Setup(t, "")
	if err := cmdHunt([]string{"--safe", "--target", "127.0.0.1", "--modules", "burp-otp"}); err != nil {
		t.Fatalf("cmdHunt: %v", err)
	}
	for _, c := range censusH03Candidates(t, dir) {
		if c.Module == "burp-otp" {
			t.Fatalf("no --har must yield no burp-otp candidate, got %+v", c)
		}
	}
	// Skipped WITH a reason: the checkpoints log must carry the
	// hunt/burp-otp/skipped entry (the h05 invisibility bug).
	data, err := os.ReadFile(filepath.Join(dir, "checkpoints.jsonl"))
	if err != nil {
		t.Fatalf("checkpoints.jsonl unreadable: %v", err)
	}
	if !strings.Contains(string(data), `"step":"hunt"`) || !strings.Contains(string(data), `"item":"burp-otp"`) || !strings.Contains(string(data), `"status":"skipped"`) {
		t.Fatalf("want a hunt/burp-otp/skipped checkpoint entry, got:\n%s", string(data))
	}
}
