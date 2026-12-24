package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"shikari/core/noskip"
)

// Lane N6: saved consent found via --base even when cwd/home
// argument is an unrelated session dir outside the home tree.
func TestLaneNConsentViaBase(t *testing.T) {
	home := t.TempDir()
	session := t.TempDir() // NOT under home
	if err := os.MkdirAll(filepath.Join(session, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: lab.example.test\nin_scope:\n  - lab.example.test\n"
	if err := os.WriteFile(filepath.Join(session, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := noskip.LoadConsents(filepath.Join(home, "config", "consents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.GrantWithHosts("graphql", "lab.example.test", noskip.ScopeHash([]string{"lab.example.test"}),
		[]string{"lab.example.test"}, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if approveWithConsent(nil, session, "graphql") {
		t.Fatal("consent found without base (test setup wrong)")
	}
	if !approveWithConsent([]string{"--base", home}, session, "graphql") {
		t.Fatal("saved consent not found via --base")
	}
}
