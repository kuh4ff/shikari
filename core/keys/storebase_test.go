// F1 (3 Dec 2026): the TUI's captured base directory for DefaultPath(".").
package keys

import (
	"path/filepath"
	"testing"
)

func TestSetStoreBaseOverride(t *testing.T) {
	base := t.TempDir()
	abs, err := filepath.Abs(base)
	if err != nil {
		t.Fatal(err)
	}
	SetStoreBase(base)
	defer SetStoreBase("")
	if got := StoreBase(); got != abs {
		t.Fatalf("StoreBase() = %q, want %q", got, abs)
	}
	if got := DefaultPath("."); got != filepath.Join(abs, "config", "keys.yaml") {
		t.Fatalf("DefaultPath(\".\") with override = %q, want the base store", got)
	}
	// An explicit dir is unaffected by the override.
	if got := DefaultPath(base); got != filepath.Join(base, "config", "keys.yaml") {
		t.Fatalf("DefaultPath(base) = %q", got)
	}
	SetStoreBase("")
	if got := DefaultPath("."); got != filepath.Join(".", "config", "keys.yaml") {
		t.Fatalf("DefaultPath(\".\") after clear = %q, want ./config/keys.yaml", got)
	}
}
