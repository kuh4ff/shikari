package toolwatch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFfufSilentAndHealthyNext21(t *testing.T) {
	if !SilentByDesign("ffuf", []string{"-s", "-json"}) {
		t.Fatal("ffuf -s must be silent-by-design")
	}
	if SilentByDesign("interactsh-client", []string{"-s", "oast.example"}) {
		t.Fatal("interactsh -s <server> must never read silent")
	}
	dir := t.TempDir()
	wl := filepath.Join(dir, "words.txt")
	var b strings.Builder
	for i := 0; i < 4000; i++ {
		b.WriteString("word\n")
	}
	if err := os.WriteFile(wl, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	argv := []string{"-u", "http://127.0.0.1/FUZZ", "-w", wl, "-s", "-json", "-rate", "5", "-t", "2"}
	got := NormalSilentFor("ffuf", argv, 600*time.Second)
	// 4000/5 + 15 = 815s healthy silence, not fixed 60s.
	if got != 815*time.Second {
		t.Fatalf("ffuf normal silent = %v, want 815s (wordlist/rate)", got)
	}
	// Small corpus: floor 30s.
	small := filepath.Join(dir, "small.txt")
	if err := os.WriteFile(small, []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = NormalSilentFor("ffuf", []string{"-w", small, "-rate", "5", "-s"}, 120*time.Second)
	if got != 30*time.Second {
		t.Fatalf("small ffuf normal = %v, want 30s floor", got)
	}
	// No wordlist in argv: profile value stands.
	if got := NormalSilentFor("ffuf", []string{"-s"}, 120*time.Second); got != 60*time.Second {
		t.Fatalf("ffuf profile normal = %v, want 60s", got)
	}
}
