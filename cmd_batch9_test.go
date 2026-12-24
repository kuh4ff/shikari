package main

// Batch 9 root tests (cred-lane): a stored Shodan key flips
// the `tools list --credential-status` shodan row to ok, the
// Censys row aggregates both forms (ok if either is ok), and
// the discover pre-flight table lists the Batch 9 runners.
// No network call is made by any of these tests (stored
// last_status is reported as-is). Synthetic keys only.

import (
	"strings"
	"testing"

	"shikari/core/keys"
)

func TestBatch9ToolsListShodanRowFlipsToOK(t *testing.T) {
	neutralisePreflightHome(t)
	t.Setenv("SHODAN_API_KEY", "")
	t.Setenv("CENSYS_PAT", "")
	t.Setenv("CENSYS_API_ID", "")
	t.Setenv("CENSYS_API_SECRET", "")
	store := preflightStoreArg(t)
	st := keys.NewStore(store)
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	// A stored Shodan key validated ok, and a stored Censys
	// PAT validated ok (legacy pair left missing).
	if err := st.Put("shodan", &keys.Entry{Value: "0123456789abcdef0123456789abcdef", LastStatus: keys.StatusOK}); err != nil {
		t.Fatal(err)
	}
	if err := st.Put("censys_pat", &keys.Entry{Value: "censys-pat-synthetic-0123456789abcdef", LastStatus: keys.StatusOK}); err != nil {
		t.Fatal(err)
	}
	out, err := captureKeysStdout(t, func() error {
		return cmdToolsList([]string{"--store", store, "--credential-status"})
	})
	if err != nil {
		t.Fatalf("tools list --credential-status: %v", err)
	}
	// The shodan row must read ok now (it read missing in
	// the Batch 2 test with no stored key).
	lines := strings.Split(out, "\n")
	shodanOK, censysOK := false, false
	for _, line := range lines {
		if strings.Contains(line, "shodan") && strings.Contains(line, "ok") {
			shodanOK = true
		}
		if strings.Contains(line, "censys") && strings.Contains(line, "ok") {
			censysOK = true
		}
	}
	if !shodanOK {
		t.Errorf("tools list output has no ok shodan row:\n%s", out)
	}
	if !censysOK {
		t.Errorf("tools list output has no ok censys row (PAT stored, legacy missing — either form ok must aggregate to ok):\n%s", out)
	}
}

func TestBatch9DiscoverPreflightListsNewRunners(t *testing.T) {
	neutralisePreflightHome(t)
	t.Setenv("SHODAN_API_KEY", "")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GITLAB_TOKEN", "")
	store := preflightStoreArg(t)
	out, err := captureKeysStdout(t, func() error {
		_, err := runCredentialPreflight("discover", []string{"--store", store}, t.TempDir())
		return err
	})
	if err != nil {
		t.Fatalf("discover pre-flight with no keys must not fail without --require-keys, got %v", err)
	}
	for _, want := range []string{
		"subfinder", "chaos", "github-subdomains", "gitlab-subdomains",
		"shodan", "censys", "s3scanner", "cloud-enum",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("discover pre-flight table must list %s:\n%s", want, out)
		}
	}
	// cloud-enum is keyless by design: its row degrades, it
	// never blocks the run on a missing cloud key.
	if !strings.Contains(out, "cloud-enum") {
		t.Errorf("discover pre-flight table must list cloud-enum:\n%s", out)
	}
}
