package external

import (
	"strings"
	"testing"

	"shikari/discovery"
)

// NEXT13: wpprobe shares the WordPress fingerprint gate; its
// negative reason must name wpprobe, not wpscan (NEXT12 lab
// registry row read "wpprobe: ... — wpscan never runs blind").
func TestNext13WPProbeGateNamesWPProbe(t *testing.T) {
	ok, reason := looksWordPressFor("wpprobe", discovery.Inventory{}, testScope(), t.TempDir())
	if ok {
		t.Fatal("empty inventory must not fingerprint WordPress")
	}
	if !strings.Contains(reason, "wpprobe never runs blind") {
		t.Fatalf("wpprobe gate reason must name wpprobe, got %q", reason)
	}
	if strings.Contains(reason, "wpscan") {
		t.Fatalf("wpprobe gate reason must not name wpscan, got %q", reason)
	}
	ok, reason = looksWordPress(discovery.Inventory{}, testScope(), t.TempDir())
	if ok || !strings.Contains(reason, "wpscan never runs blind") {
		t.Fatalf("wpscan gate reason unchanged, got ok=%v %q", ok, reason)
	}
}
