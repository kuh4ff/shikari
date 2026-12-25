package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/tools"
)

// NEXT5 decision matrix: bina consent download 0 (prompt-no,
// --no-install, non-interactive), consent par install progress
// ke saath, failure named, hunt kabhi install se nahi rukta.
func consentTestEnv(t *testing.T) string {
	t.Helper()
	bundled := t.TempDir()
	t.Setenv(tools.BundledDirEnv, bundled)
	t.Setenv("PATH", t.TempDir()) // subset tools cannot resolve
	t.Setenv("SHIKARI_INSTALL_CONSENT", "")
	old := huntSource
	huntSource = "cli"
	t.Cleanup(func() {
		huntSource = old
		tools.SetGoBootstrapConsent(false)
	})
	return bundled
}

func TestInstallConsentNoConsentNoDownloadNext5(t *testing.T) {
	consentTestEnv(t)
	cases := []struct {
		name        string
		args        []string
		stdin       string
		interactive bool
		decision    string
	}{
		{"non-interactive", []string{"--install-tools", "unew,gau"}, "", false, "not-asked-non-interactive"},
		{"no-install", []string{"--no-install", "--install-tools", "unew,gau"}, "", true, "no-install-flag"},
		{"prompt-no", []string{"--install-tools", "unew,gau"}, "n\n", true, "prompt-no"},
		{"prompt-enter", []string{"--install-tools", "unew,gau"}, "\n", true, "prompt-no"},
		{"prompt-eof", []string{"--install-tools", "unew,gau"}, "", true, "prompt-no"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runDir := t.TempDir()
			downloads := 0
			var out bytes.Buffer
			rec, err := runInstallConsentFlow(tc.args, runDir,
				strings.NewReader(tc.stdin), &out, tc.interactive,
				func(name string) error { downloads++; return nil }, nil)
			if err != nil {
				t.Fatal(err)
			}
			if downloads != 0 || rec.Downloads != 0 {
				t.Fatalf("bina consent download hua: %d (rec %d)", downloads, rec.Downloads)
			}
			if rec.Decision != tc.decision {
				t.Fatalf("decision=%q want %q\n%s", rec.Decision, tc.decision, out.String())
			}
			if len(rec.Skipped) != 2 {
				t.Fatalf("named skips=%d want 2: %+v", len(rec.Skipped), rec.Skipped)
			}
			for _, sk := range rec.Skipped {
				if !strings.Contains(sk.Reason, "install-consent") {
					t.Fatalf("skip reason unnamed: %+v", sk)
				}
			}
			// Record + missing-tools aggregate on disk (report).
			data, err := os.ReadFile(filepath.Join(runDir, "install-consent.json"))
			if err != nil {
				t.Fatal(err)
			}
			var disk installConsentRecord
			if json.Unmarshal(data, &disk) != nil || disk.Decision != tc.decision {
				t.Fatalf("install-consent.json wrong: %s", data)
			}
			mt, err := os.ReadFile(filepath.Join(runDir, "discovery", "missing-tools.json"))
			if err != nil || !strings.Contains(string(mt), "unew") {
				t.Fatalf("missing-tools aggregate missing: %v %s", err, mt)
			}
			if !strings.Contains(out.String(), "0 downloaded") {
				t.Fatalf("output must say 0 downloaded:\n%s", out.String())
			}
		})
	}
}

func TestInstallConsentYesInstallsNext5(t *testing.T) {
	consentTestEnv(t)
	for _, tc := range []struct {
		name  string
		args  []string
		stdin string
	}{
		{"yes-flag", []string{"--yes", "--install-tools", "unew,gau"}, ""},
		{"prompt-yes", []string{"--install-tools", "unew,gau"}, "y\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runDir := t.TempDir()
			var installed []string
			var out bytes.Buffer
			rec, err := runInstallConsentFlow(tc.args, runDir,
				strings.NewReader(tc.stdin), &out, true,
				func(name string) error {
					installed = append(installed, name)
					if name == "gau" {
						return fmt.Errorf("simulated download failure")
					}
					return nil
				},
				func(ctx context.Context, names []string) (map[string]string, error) {
					return nil, fmt.Errorf("wsl must not be called for native subset")
				})
			if err != nil {
				t.Fatal(err)
			}
			if len(installed) != 2 || len(rec.Installed) != 1 || len(rec.Failed) != 1 {
				t.Fatalf("installed=%v rec=%+v", installed, rec)
			}
			if !strings.Contains(rec.Failed["gau"], "simulated") {
				t.Fatalf("failure not named: %+v", rec.Failed)
			}
			for _, want := range []string{"[1/2]", "[2/2]", "ok unew", "FAIL gau",
				"estimated", "Approve gates unchanged"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("output missing %q:\n%s", want, out.String())
				}
			}
		})
	}
}

func TestInstallConsentRefusalsNext5(t *testing.T) {
	consentTestEnv(t)
	var out bytes.Buffer
	if _, err := runInstallConsentFlow(
		[]string{"--yes", "--no-install"}, t.TempDir(),
		strings.NewReader(""), &out, true, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "contradict") {
		t.Fatalf("conflict must refuse: %v", err)
	}
	downloads := 0
	if _, err := runInstallConsentFlow(
		[]string{"--yes", "--install-tools", "no-such-tool-xyz"}, t.TempDir(),
		strings.NewReader(""), &out, true,
		func(name string) error { downloads++; return nil }, nil); err == nil ||
		!strings.Contains(err.Error(), "no-such-tool-xyz") || downloads != 0 {
		t.Fatalf("unknown subset must refuse with 0 downloads: err=%v downloads=%d", err, downloads)
	}
	// --yes kabhi auto-approve nahi.
	if autoApproveOn([]string{"--yes"}) {
		t.Fatal("--yes turned auto-approve on")
	}
}
