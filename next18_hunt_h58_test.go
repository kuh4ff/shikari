package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// NEXT18 hunt accounting pins. H58 primary probe wired hai
// (modules/pack h58_census): surface present par primary ran
// altflow census alternate ko hara kar registry ran dega;
// surface absent par primary no-surface skip + alternate =
// degraded:partial hi rahega (primary coverage daava nahi).
// Ran fake se nahi badhega: dono shape ek-ek pin.

func TestNext18H58PrimaryRanBeatsAlternate(t *testing.T) {
	dir := t.TempDir()
	events := "" +
		next17HunterEvent("H58", "done", "1 new candidate(s)") +
		next17AltEvent("H58", "done", "0 new candidate(s) - degraded:partial alternate-only (census alternate from scope account names and inventory host set; names and counts only, no secret material read): consumed endpoints=34 matched=0 distinct; http_probes=0 attributed; candidates=0, primary flow not tested, next: user provides NHI/key-management surface in scope")
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(events), 0o644); err != nil {
		t.Fatal(err)
	}
	j := loadRunJournal(dir)
	rows := buildRegistryAccounting(&bundleModel{}, j)
	for _, r := range rows {
		if r.Kind == "hunter" && r.ID == "H58" {
			if r.Status != "ran" || r.NamedState != "ran" {
				t.Fatalf("H58 primary-ran status=%q named=%q want ran/ran (reason=%q)", r.Status, r.NamedState, r.Reason)
			}
			return
		}
	}
	t.Fatal("H58 registry row gayab")
}

func TestNext18H58NoSurfaceStaysPartial(t *testing.T) {
	dir := t.TempDir()
	skip := "h58: no NHI/key-custody surface in inventory (no-surface) — census: 34 endpoint(s) scanned, 4 named account(s), 0 auth role(s), 0 auth endpoint(s); names/counts only, no secret value read or stored; 0 key/token/webhook/service-account route or secret-shaped name; empty census is empty, never clean custody"
	events := "" +
		next17HunterEvent("H58", "skipped", skip) +
		next17AltEvent("H58", "done", "0 new candidate(s) - degraded:partial alternate-only (census alternate from scope account names and inventory host set; names and counts only, no secret material read): consumed endpoints=34 matched=0 distinct; http_probes=0 attributed; candidates=0, primary flow not tested, next: user provides NHI/key-management surface in scope (api-keys/service-account/webhook/token routes) or repo/cloud IAM scope for custody review; secret validity stays verify-secret gate")
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(events), 0o644); err != nil {
		t.Fatal(err)
	}
	j := loadRunJournal(dir)
	rows := buildRegistryAccounting(&bundleModel{}, j)
	for _, r := range rows {
		if r.Kind == "hunter" && r.ID == "H58" {
			if r.Status != "degraded:partial" {
				t.Fatalf("H58 no-surface status=%q want degraded:partial (reason=%q)", r.Status, r.Reason)
			}
			if !strings.Contains(r.Reason, "primary flow not tested") {
				t.Fatalf("H58 partial reason primary-not-tested named nahi: %q", r.Reason)
			}
			goto named
		}
	}
	t.Fatal("H58 registry row gayab")
named:
	// Skip reason ka named state no-surface hai, session/api-key
	// keyword-guess nahi (reason me account/token shabd hain).
	state, _ := core.CannotRunState(skip)
	if state != "cannot-run:no-surface" {
		t.Fatalf("H58 skip named state=%q want cannot-run:no-surface", state)
	}
}
