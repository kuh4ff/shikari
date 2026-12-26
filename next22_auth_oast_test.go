package main

// NEXT22 Lane B unit pins:
//  1. Wrong explicit --chrome / CHROME_PATH is named with the
//     exact correction, never generic "no Chrome found".
//  2. OAST oversized-interactions doctor note uses the same
//     effective (env-overridden) bound as restart rotation,
//     with exact bytes.

import (
	"os"

	"path/filepath"
	"shikari/core/oast"
	"strings"
	"testing"
)

func TestNext22ChromeWrongExplicitPathNamed(t *testing.T) {
	t.Setenv("CHROME_PATH", "")
	sig := chromeSignal(t.TempDir(), "/nonexistent/next22/chrome", true)
	if sig.Status != "WARN" {
		t.Fatalf("status=%s want WARN (%+v)", sig.Status, sig)
	}
	if !strings.Contains(sig.Detail, "--chrome") || !strings.Contains(sig.Detail, "/nonexistent/next22/chrome") {
		t.Fatalf("detail must name source+bad path: %q", sig.Detail)
	}
	if strings.Contains(sig.Detail, "no Chrome binary found") {
		t.Fatalf("generic detail leaked: %q", sig.Detail)
	}
	if !strings.Contains(sig.Fix, "auto-detects") || !strings.Contains(sig.Fix, "setup --only chrome --probe") {
		t.Fatalf("fix must carry exact next step: %q", sig.Fix)
	}
}

func TestNext22ChromeWrongEnvPathNamed(t *testing.T) {
	t.Setenv("CHROME_PATH", "/nonexistent/next22/env-chrome")
	sig := chromeSignal(t.TempDir(), "", true)
	if !strings.Contains(sig.Detail, "CHROME_PATH") || !strings.Contains(sig.Detail, "/nonexistent/next22/env-chrome") {
		t.Fatalf("detail must name CHROME_PATH+bad path: %q", sig.Detail)
	}
	if !strings.Contains(sig.Fix, "unset CHROME_PATH") {
		t.Fatalf("fix must name unset step: %q", sig.Fix)
	}
}

func TestNext22OASTOversizedNoteUsesEnvCap(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	t.Setenv("SHIKARI_OAST_INTERACTIONS_MAX_BYTES", "1024")
	home := wave4Home(t, nil, "https://payload123.oast.fun")
	inter := filepath.Join(home, "config", "oast-interactions.jsonl")
	if err := os.WriteFile(inter, []byte(strings.Repeat("x", 4096)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := oastSignal(home, false)
	if !strings.Contains(sig.Detail, "4097 bytes over the 1024 byte bound") {
		t.Fatalf("doctor note must name exact size+env bound: %q", sig.Detail)
	}
	if !strings.Contains(sig.Detail, "rotates on next managed restart") ||
		!strings.Contains(sig.Detail, "--oast-restart") {
		t.Fatalf("doctor note must name rotation+restart step: %q", sig.Detail)
	}
	if strings.Contains(sig.Detail, "0 MiB") {
		t.Fatalf("MiB rounding leak: %q", sig.Detail)
	}
	// Same bound the spawn rotation enforces.
	if got := oastInteractionsMaxBytes(); got != 1024 {
		t.Fatalf("effective cap=%d want 1024", got)
	}
}

func TestNext22OASTCapDefaultAndInvalidEnv(t *testing.T) {
	t.Setenv("SHIKARI_OAST_INTERACTIONS_MAX_BYTES", "")
	if got := oastInteractionsMaxBytes(); got != 8<<20 {
		t.Fatalf("default cap=%d want %d", got, 8<<20)
	}
	t.Setenv("SHIKARI_OAST_INTERACTIONS_MAX_BYTES", "not-a-number")
	if got := oastInteractionsMaxBytes(); got != 8<<20 {
		t.Fatalf("invalid env cap=%d want default %d", got, 8<<20)
	}
}

// NEXT22: harvest list includes rotated siblings, so a
// callback that landed before rotation still resolves.
func TestNext22HarvestResolvesPreRotationCallback(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, "config")
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	rotated := filepath.Join(cfg, "oast-interactions.jsonl.1")
	line := "{\"protocol\":\"http\",\"full-id\":\"shikari-next22-prerotation\"}\n"
	if err := os.WriteFile(rotated, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := oastInteractionsLogs(home, nil)
	found := false
	for _, l := range logs {
		if l == rotated {
			found = true
		}
	}
	if !found {
		t.Fatalf("rotated log missing from harvest list: %v", logs)
	}
	if hit := oast.FindInLogs(logs, "shikari-next22-prerotation"); hit == nil || hit.Protocol != "http" {
		t.Fatalf("pre-rotation callback not resolved: %+v", hit)
	}
}
