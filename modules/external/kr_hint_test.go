package external

import (
	"strings"
	"testing"
)

// Remaining Lane C: the kiterunner missing-binary hint must name
// the catalog entry (kiterunner), not the binary (kr) --
// `shikari tools install kr` has no catalog entry and fails.
func TestKiterunnerInstallHintNamesCatalogEntry(t *testing.T) {
	path, hint := resolveNative("kr")
	if path != "" {
		t.Skipf("kr installed at %s; hint path not exercised", path)
	}
	if !strings.Contains(hint, "shikari tools install kiterunner") {
		t.Fatalf("hint %q does not name catalog entry kiterunner", hint)
	}
}
