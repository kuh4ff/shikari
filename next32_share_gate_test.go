package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/noskip"
)

// NEXT32: share-write gate per-run only, proof aur aage.
// NEXT31 pinned census membership; this pins the negative
// space: saved consent (even a hand-written store row),
// dusra approve class, substring/near-miss spellings, --yes
// and --auto-approve=<value> spellings grant NOTHING. Only
// explicit per-run --approve share-write (or the user's
// explicit per-run --auto-approve, har gate ki tarah) grants.
func TestNext32ShareWriteGatePerRunOnly(t *testing.T) {
	// Dusra approve class / near-miss / install consent: no.
	for _, args := range [][]string{
		nil,
		{"--approve", "payloads"},
		{"--approve", "write"},
		{"--approve", "idor-write"},
		{"--approve", "exploit"},
		{"--approve", "all"},
		{"--approve", "share"},
		{"--approve", "share-write-extra"},
		{"--approve=share-write2"},
		{"--approve", "payloads,graphql,race"},
		{"--yes"},
		{"--auto-approve=false"},
		{"--auto-approve=true"},
	} {
		if approveHas(args, "share-write") {
			t.Errorf("share-write granted by %v, want per-run exact only", args)
		}
		if approveWithConsent(args, t.TempDir(), "share-write") {
			t.Errorf("approveWithConsent granted share-write by %v", args)
		}
	}
	// --auto-approve=<value> spelling is refused loudly, not
	// silently treated as the per-run opt-in.
	if err := checkAutoApproveFlags([]string{"--auto-approve=true"}); err == nil {
		t.Error("checkAutoApproveFlags accepted --auto-approve=true spelling")
	}
	// Explicit per-run grants: exact class, comma list,
	// repeated flag, and --auto-approve (user ka explicit
	// per-run opt-in; saved kabhi nahi, neeche pin).
	for _, args := range [][]string{
		{"--approve", "share-write"},
		{"--approve=share-write"},
		{"--approve", "payloads,share-write"},
		{"--approve", "payloads", "--approve", "share-write"},
		{"--auto-approve"},
	} {
		if !approveHas(args, "share-write") {
			t.Errorf("explicit per-run %v did not grant share-write", args)
		}
	}
	// Flow-routing approvals map: same negative space.
	if flowRoutingApprovals([]string{"--approve", "payloads"})["share-write"] {
		t.Error("flowRoutingApprovals granted share-write from payloads class")
	}
	if !flowRoutingApprovals([]string{"--approve", "share-write"})["share-write"] {
		t.Error("flowRoutingApprovals missed explicit share-write")
	}
	if strings.Contains(approveList([]string{"--approve", "payloads"}), "share-write") {
		t.Error("approveList leaked share-write from another class")
	}
	// Store refuses to save it (and auto-approve/all) at all.
	home := t.TempDir()
	store := &noskip.ConsentStore{Path: filepath.Join(home, "consents.json")}
	for _, gate := range []string{"share-write", "auto-approve", "all"} {
		if err := store.Grant(gate, "127.0.0.1", noskip.ScopeHash([]string{"127.0.0.1"}), time.Hour, time.Now()); err == nil {
			t.Errorf("consent store saved %q, want never-saveable refusal", gate)
		}
	}
}

// NEXT32: even a hand-written saved-consent row for
// share-write (store file edited by hand, matching target/
// scope/hosts, unexpired) does not grant the write probe,
// while a saveable gate in the same store DOES apply — the
// store path is live, the share-write exclusion is specific.
func TestNext32ShareWriteSavedConsentRowGrantsNothing(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, "config")
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 5\n"
	if err := os.WriteFile(filepath.Join(cfg, "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	consents := `{"grants":[` +
		`{"gate":"share-write","target":"127.0.0.1","scope_hash":"` + noskip.ScopeHash([]string{"127.0.0.1"}) + `","hosts":["127.0.0.1"],"granted_at":"` + time.Now().UTC().Format(time.RFC3339) + `","expires_at":"` + exp + `"},` +
		`{"gate":"graphql","target":"127.0.0.1","scope_hash":"` + noskip.ScopeHash([]string{"127.0.0.1"}) + `","hosts":["127.0.0.1"],"granted_at":"` + time.Now().UTC().Format(time.RFC3339) + `","expires_at":"` + exp + `"}` +
		`]}`
	if err := os.WriteFile(filepath.Join(cfg, "consents.json"), []byte(consents), 0o644); err != nil {
		t.Fatal(err)
	}
	// Control: saveable gate from the same hand-written store
	// applies, proving the fixture/store path is really read.
	if !approveWithConsent(nil, home, "graphql") {
		t.Fatal("saved graphql consent did not apply - fixture/store path dead, share-write result would prove nothing")
	}
	if approveWithConsent(nil, home, "share-write") {
		t.Fatal("hand-written saved share-write consent granted the write probe - per-run only toota")
	}
	// And the explicit per-run flag still grants on top.
	if !approveWithConsent([]string{"--approve", "share-write"}, home, "share-write") {
		t.Fatal("explicit --approve share-write did not grant")
	}
}
