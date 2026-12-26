package external

// Next11 (26 Dec 2026): confirmer checked==0 outcome sach.
// Lab hunt me nosqli candidate EV-NOSQL-001 target-rebuild
// par skip hua ([PAYLOAD] percent-encoded; gate faisla
// parent ka, chhua nahi), checked=0 par SkippedAll false
// raha, outcome "empty" bana aur registry degraded-empty
// empty-unproven dikhaya jabki tool chala hi nahi. Ab
// checked==0 = SkippedAll named reason ke saath.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

func TestNext11NosqliCheckedZeroSkippedAll(t *testing.T) {
	// Fake binary: rebuild-skip path binary-present maangta
	// hai; asal nosqli chalana hi nahi hai (checked=0).
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nosqli"),
		[]byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	cand := b5NosqlCand()
	cand.URL = "https://example.com/search?q=%5BPAYLOAD%5D"
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	stats, _ := ConfirmNoSQLWithNosqli(nil, scope,
		[]core.Candidate{cand}, true, t.TempDir(), nil)
	if stats.Checked != 0 {
		t.Fatalf("checked=%d, want 0 (rebuild skip)", stats.Checked)
	}
	if !stats.SkippedAll {
		t.Fatalf("SkippedAll=false checked=0 par: %+v", stats)
	}
	if !strings.Contains(stats.Reason, "[PAYLOAD]") {
		t.Fatalf("reason me asal skip wajah nahi: %q", stats.Reason)
	}
}

func TestNext11NosqliNoCandidateSkippedAll(t *testing.T) {
	stats, _ := ConfirmNoSQLWithNosqli(nil, nil, nil, true, t.TempDir(), nil)
	if !stats.SkippedAll || stats.Checked != 0 {
		t.Fatalf("no-candidate shape: %+v", stats)
	}
	if !strings.Contains(stats.Reason, "no inj_nosql candidates") {
		t.Fatalf("reason: %q", stats.Reason)
	}
}
