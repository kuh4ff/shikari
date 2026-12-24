package core

import (
	"strings"
	"testing"
	"time"
)

func TestNextwave5SecretModeAndProof(t *testing.T) {
	if SensitiveToolOutputMode("jsluice", []string{"jsluice", "urls", "x.js"}) {
		t.Fatal("jsluice urls must not be suppressed")
	}
	if !SensitiveToolOutputMode("jsluice", []string{"jsluice", "secrets", "x.js"}) {
		t.Fatal("jsluice secrets must be suppressed")
	}
	if SensitiveToolOutputMode("jsubfinder", []string{"jsubfinder", "-d", "x"}) {
		t.Fatal("jsubfinder without -s is not secret mode")
	}
	ex := SecretProofExcerpt("trufflehog", []byte("aws key AKIASECRETVALUE123\n"))
	if strings.Contains(ex, "AKIASECRETVALUE") || !strings.Contains(ex, "sha256=") || !strings.Contains(ex, "aws:1") {
		t.Fatalf("proof excerpt leaks or lacks hash: %s", ex)
	}
	if got := (RunOptions{Aggressive: true}).NucleiTimeout(); got > 6*time.Minute {
		t.Fatalf("nuclei aggressive %v exceeds 40%% external allocation", got)
	}
}
