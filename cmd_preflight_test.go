package main

// Tests for the Batch 2 run-start hook (cmd_preflight.go) and
// `tools list --credential-status` (cmd_tools.go). The store
// lives in a temp dir (--store); the validator is the real
// keys.DefaultClient() unless a test swaps keysValidator — the
// missing-key paths below make no network call at all, so no
// fake server is needed. No real credential appears here.
//
// Laptop note: the wpscan+asnmap live table test (pre-flight
// table printed at run start for a real run) and the
// --require-keys-before-run-start test against a real discover
// need the laptop tree + a scope file; they are listed in
// phase2/batch-2/REPORT.md, not faked here.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/keys"
)

func preflightStoreArg(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "config", "keys.yaml")
}

// neutralisePreflightHome points HOME/USERPROFILE at an empty
// temp dir and clears the PDCP/WPScan env vars, so the Batch 3
// tool-config leg (scan.yml, pdcp.yaml, provider-config.yaml
// in the real profile) cannot flip a missing-key assertion on
// the laptop. The assertions are unchanged — only the
// environment is controlled, so the test tests the code, not
// the operator's machine.
func neutralisePreflightHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("WPSCAN_API_TOKEN", "")
	t.Setenv("PDCP_API_KEY", "")
	t.Setenv("PD_API_KEY", "")
}

func TestRunCredentialPreflightHuntMissingContinuesDegraded(t *testing.T) {
	neutralisePreflightHome(t)
	store := preflightStoreArg(t)
	outDir := t.TempDir()
	out, err := captureKeysStdout(t, func() error {
		_, err := runCredentialPreflight("hunt", []string{"--store", store}, outDir)
		return err
	})
	if err != nil {
		t.Fatalf("missing keys without --require-keys must continue degraded, got %v", err)
	}
	for _, want := range []string{"pre-flight: credentials (hunt)", "wpscan", "nuclei", "degraded", "keys add wpscan"} {
		if !strings.Contains(out, want) {
			t.Errorf("pre-flight output %q must contain %q", out, want)
		}
	}
	// JSON manifest written next to the run outputs.
	data, err := os.ReadFile(filepath.Join(outDir, "preflight-credentials.json"))
	if err != nil {
		t.Fatalf("manifest not written: %v", err)
	}
	if !strings.Contains(string(data), `"command": "hunt"`) || !strings.Contains(string(data), `"status": "missing"`) {
		t.Errorf("manifest %s", data)
	}
}

func TestRunCredentialPreflightRequireKeysFailsFast(t *testing.T) {
	neutralisePreflightHome(t)
	store := preflightStoreArg(t)
	outDir := t.TempDir()
	out, err := captureKeysStdout(t, func() error {
		_, err := runCredentialPreflight("hunt", []string{"--store", store, "--require-keys"}, outDir)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "--require-keys") {
		t.Fatalf("missing keys with --require-keys must be a hard error, got %v", err)
	}
	// The table still prints first (the operator sees what
	// blocked the run), then the error names the fix.
	for _, want := range []string{"pre-flight: credentials (hunt)", "keys add wpscan", "keys add pdcp"} {
		if !strings.Contains(out, want) && !strings.Contains(err.Error(), want) {
			t.Errorf("require-keys output/error must name %q (out=%q err=%v)", want, out, err)
		}
	}
	if !strings.Contains(err.Error(), "https://wpscan.com/register") {
		t.Errorf("require-keys error must print the signup link: %v", err)
	}
}

func TestRunValidatePreflightNoSSRFNeedsNothing(t *testing.T) {
	store := preflightStoreArg(t)
	// chdir so the "." manifest lands in the temp dir.
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	cands := []core.Candidate{{Module: "a01_access", ID: "c1"}}
	out, err := captureKeysStdout(t, func() error {
		_, err := runValidatePreflight([]string{"--store", store}, cands)
		return err
	})
	if err != nil {
		t.Fatalf("validate without SSRF must not fail: %v", err)
	}
	if !strings.Contains(out, "no API-tool credential needed") {
		t.Errorf("validate without SSRF must print the empty table, got %q", out)
	}
	if _, err := os.Stat(filepath.Join(tmp, "preflight-credentials.json")); err != nil {
		t.Errorf("validate manifest not written: %v", err)
	}
}

func TestRunValidatePreflightWithSSRFNeedsPDCP(t *testing.T) {
	neutralisePreflightHome(t)
	store := preflightStoreArg(t)
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	cands := []core.Candidate{{Module: "h07_ssrf", ID: "c-ssrf"}}
	out, err := captureKeysStdout(t, func() error {
		_, err := runValidatePreflight([]string{"--store", store}, cands)
		return err
	})
	if err != nil {
		t.Fatalf("validate with SSRF + missing PDCP (no --require-keys) must continue: %v", err)
	}
	for _, want := range []string{"interactsh-client", "keys add pdcp"} {
		if !strings.Contains(out, want) {
			t.Errorf("validate SSRF output %q must contain %q", out, want)
		}
	}
}

func TestToolsListCredentialStatus(t *testing.T) {
	neutralisePreflightHome(t)
	store := preflightStoreArg(t)
	// Store one ok wpscan key so its row flips to ok; shodan
	// stays missing.
	st := keys.NewStore(store)
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	if err := st.Put("wpscan", &keys.Entry{Value: "0123456789abcdef0123456789abcdef", LastStatus: keys.StatusOK}); err != nil {
		t.Fatal(err)
	}
	out, err := captureKeysStdout(t, func() error {
		return cmdToolsList([]string{"--store", store, "--credential-status"})
	})
	if err != nil {
		t.Fatalf("tools list --credential-status: %v", err)
	}
	for _, want := range []string{"needs-key", "wpscan", "yes", "ok", "shodan", "missing"} {
		if !strings.Contains(out, want) {
			t.Errorf("tools list output %q must contain %q", out, want)
		}
	}
	// A keyless tool shows needs-key no.
	if !strings.Contains(out, "nmap") {
		t.Fatalf("tools list output must include nmap, got %q", out)
	}
	// The wpscan row must carry its unlocks line.
	if !strings.Contains(out, "Vuln data") {
		t.Errorf("tools list output must carry the wpscan unlocks line: %q", out)
	}
}
