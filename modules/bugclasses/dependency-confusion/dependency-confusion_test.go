package dependencyconfusion

import (
	"os"
	"path/filepath"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestIsPrivateScopeName(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"@acme/internal-sdk", true},
		{"@myorg/utils", true},
		{"lodash", false},
		{"internal-auth", true},
		{"private-config", true},
		{"react", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isPrivateScopeName(tc.name); got != tc.want {
			t.Errorf("isPrivateScopeName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	sbom := `{"components": [
		{"name": "@acme/internal-sdk", "version": "1.2.3"},
		{"name": "lodash", "version": "4.17.21"},
		{"name": "private-config", "version": "0.1.0"}
	]}`
	if err := os.WriteFile(filepath.Join(dir, "sbom.json"), []byte(sbom), 0o644); err != nil {
		t.Fatal(err)
	}
	old := sbomPath
	sbomPath = filepath.Join(dir, "sbom.json")
	defer func() { sbomPath = old }()

	cands, _ := Hunter{}.Run(nil, discovery.Inventory{}, &core.Scope{Target: "127.0.0.1"})
	if len(cands) != 1 {
		t.Fatalf("want 1 Info candidate, got %+v", cands)
	}
	if cands[0].Severity != "Info" {
		t.Fatalf("identify-mode hunter must emit Info, got %+v", cands[0])
	}
	if ok, _ := (Hunter{}).Reconfirm(nil, cands[0]); ok {
		t.Fatal("identify-mode reconfirm must return false")
	}

	// Clean SBOM: no private-scope names -> no candidate.
	sbom2 := `{"components": [{"name": "lodash", "version": "4.17.21"}]}`
	if err := os.WriteFile(filepath.Join(dir, "sbom.json"), []byte(sbom2), 0o644); err != nil {
		t.Fatal(err)
	}
	cands2, _ := Hunter{}.Run(nil, discovery.Inventory{}, &core.Scope{Target: "127.0.0.1"})
	if len(cands2) != 0 {
		t.Fatalf("want 0 candidates for public-only SBOM, got %+v", cands2)
	}

	// Missing SBOM -> skip note, no candidate.
	sbomPath = filepath.Join(dir, "missing.json")
	cands3, skips := Hunter{}.Run(nil, discovery.Inventory{}, &core.Scope{Target: "127.0.0.1"})
	if len(cands3) != 0 || len(skips) == 0 {
		t.Fatalf("want skip note for missing SBOM, got %+v / %v", cands3, skips)
	}
}
