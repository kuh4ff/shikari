package discovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"shikari/core"
)

// Katana's run must be provable from artifacts (plan/26 §2): a
// katana.json summary is written whether the binary is missing,
// its output fails to parse, or it succeeds.
func TestRunKatanaWritesSummaryWhenMissing(t *testing.T) {
	// Empty PATH and neutralised fallback dirs (plan/50: katana
	// is also resolved from ~/workspace/bin and $SHIKARI_TOOLS_DIR,
	// so PATH alone no longer guarantees absence).
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	// Bundled dir now ships a real katana (plan/54) and resolves
	// first — point it at an empty dir so "missing" stays missing.
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	RunKatana(nil, &core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir, nil)
	data, err := os.ReadFile(filepath.Join(outDir, "katana.json"))
	if err != nil {
		t.Fatalf("katana.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("katana.json is not valid JSON: %v", err)
	}
	if sum.Tool != "katana" || sum.Found || sum.Ran {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
	if sum.Generated == "" {
		t.Fatal("want a generated timestamp")
	}
}

func TestWriteKatanaSummaryRoundTrip(t *testing.T) {
	outDir := t.TempDir()
	writeKatanaSummary(outDir, KatanaSummary{
		Tool: "katana", Found: true, Ran: true, Note: "ran OK",
		URLsCrawled: 3, EndpointsAdded: 1,
		URLs: []string{"https://kuashal.tech/", "https://kuashal.tech/a", "https://kuashal.tech/b"},
	})
	data, err := os.ReadFile(filepath.Join(outDir, "katana.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.URLsCrawled != 3 || sum.EndpointsAdded != 1 || len(sum.URLs) != 3 {
		t.Fatalf("round trip lost data: %+v", sum)
	}
}
