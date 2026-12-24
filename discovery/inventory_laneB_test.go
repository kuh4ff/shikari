package discovery

// Fix wave 19 Dec 2026, Lane B: inventory generation is monotonic
// per run dir and stage (seed/final) is persisted, so a consumer
// can always tell which inventory generation it read. Legacy
// inventory.json without a generation loads as 0; next write is 1.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLaneBInventoryGenerationMonotonic(t *testing.T) {
	dir := t.TempDir()
	inv := Inventory{Target: "lab.example.test", Endpoints: []Endpoint{{URL: "https://lab.example.test/"}}}
	wantStages := []string{"seed", "seed", "final"}
	for i, stage := range wantStages {
		written, err := WriteInventoryGen(dir, inv, stage)
		if err != nil {
			t.Fatal(err)
		}
		if written.Generation != i+1 {
			t.Fatalf("write %d generation = %d, want %d", i+1, written.Generation, i+1)
		}
		if written.Stage != stage {
			t.Fatalf("write %d stage = %q, want %q", i+1, written.Stage, stage)
		}
		loaded, err := LoadInventory(dir)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.Generation != i+1 || loaded.Stage != stage {
			t.Fatalf("loaded generation/stage = %d/%q, want %d/%q",
				loaded.Generation, loaded.Stage, i+1, stage)
		}
		inv = written
	}
}

func TestLaneBInventoryLegacyGenerationZero(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"target":"lab.example.test","generated":"2026-12-19T00:00:00Z","endpoints":[]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadInventory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Generation != 0 {
		t.Fatalf("legacy generation = %d, want 0", loaded.Generation)
	}
	written, err := WriteInventoryGen(dir, loaded, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if written.Generation != 1 {
		t.Fatalf("next write generation = %d, want 1", written.Generation)
	}
	// Plain WriteInventory also bumps (no silent same-generation
	// rewrite) and restamps Generated.
	if err := WriteInventory(dir, written); err != nil {
		t.Fatal(err)
	}
	again, err := LoadInventory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Generation != 2 {
		t.Fatalf("WriteInventory generation = %d, want 2", again.Generation)
	}
	if again.Generated == "" || again.Generated == "2026-12-19T00:00:00Z" {
		t.Fatalf("Generated not restamped: %q", again.Generated)
	}
}
